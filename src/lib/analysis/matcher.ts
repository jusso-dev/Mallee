import { and, eq, inArray, sql } from "drizzle-orm";
import { db } from "@/db";
import {
  analysisRuns,
  components,
  findings,
  vulnerabilities,
  type Component,
} from "@/db/schema";
import { vulnSources } from "@/lib/vuln-sources/registry";
import type { NormalisedVulnerability } from "@/lib/vuln-sources/interface";

export type AnalysisOptions = {
  organisationId: string;
  trigger: "scheduled" | "manual" | "upload";
  componentIds?: string[];
};

export type AnalysisResult = {
  runId: string;
  vulnerabilitiesAdded: number;
  findingsCreated: number;
  componentsChecked: number;
};

async function upsertVulnerability(v: NormalisedVulnerability): Promise<string> {
  // Insert if new, update modified fields if the source has refreshed it.
  const existing = await db
    .select({ id: vulnerabilities.id, modifiedAt: vulnerabilities.modifiedAt })
    .from(vulnerabilities)
    .where(and(eq(vulnerabilities.source, v.source), eq(vulnerabilities.sourceId, v.sourceId)))
    .limit(1);

  if (existing.length > 0) {
    const row = existing[0];
    const incoming = v.modifiedAt?.getTime() ?? 0;
    const stored = row.modifiedAt?.getTime() ?? 0;
    if (incoming > stored) {
      await db
        .update(vulnerabilities)
        .set({
          aliases: v.aliases,
          title: v.title,
          description: v.description,
          cvssVector: v.cvssVector,
          cvssScore: v.cvssScore,
          severity: v.severity,
          cwe: v.cwe,
          publishedAt: v.publishedAt,
          modifiedAt: v.modifiedAt,
          affectedRanges: v.affectedRanges,
          references: v.references,
        })
        .where(eq(vulnerabilities.id, row.id));
    }
    return row.id;
  }

  const [inserted] = await db
    .insert(vulnerabilities)
    .values({
      source: v.source,
      sourceId: v.sourceId,
      aliases: v.aliases,
      title: v.title,
      description: v.description,
      cvssVector: v.cvssVector,
      cvssScore: v.cvssScore,
      severity: v.severity,
      cwe: v.cwe,
      publishedAt: v.publishedAt,
      modifiedAt: v.modifiedAt,
      affectedRanges: v.affectedRanges,
      references: v.references,
    })
    .returning({ id: vulnerabilities.id });
  return inserted.id;
}

async function loadComponents(opts: AnalysisOptions): Promise<Component[]> {
  if (opts.componentIds && opts.componentIds.length > 0) {
    return db
      .select()
      .from(components)
      .where(
        and(
          eq(components.organisationId, opts.organisationId),
          inArray(components.id, opts.componentIds)
        )
      );
  }
  return db
    .select()
    .from(components)
    .where(eq(components.organisationId, opts.organisationId));
}

export async function runAnalysis(opts: AnalysisOptions): Promise<AnalysisResult> {
  const [run] = await db
    .insert(analysisRuns)
    .values({
      organisationId: opts.organisationId,
      trigger: opts.trigger,
      sourcesChecked: vulnSources.map((s) => s.id),
    })
    .returning({ id: analysisRuns.id });

  let vulnerabilitiesAdded = 0;
  let findingsCreated = 0;

  const targets = await loadComponents(opts);

  for (const component of targets) {
    for (const source of vulnSources) {
      const result = await source.lookupComponent({
        name: component.name,
        version: component.version,
        purl: component.purl ?? undefined,
        ecosystem: component.ecosystem ?? undefined,
      });

      for (const vuln of result.vulnerabilities) {
        const before = await db
          .select({ id: vulnerabilities.id })
          .from(vulnerabilities)
          .where(
            and(eq(vulnerabilities.source, vuln.source), eq(vulnerabilities.sourceId, vuln.sourceId))
          )
          .limit(1);
        const wasNew = before.length === 0;
        const vulnId = await upsertVulnerability(vuln);
        if (wasNew) vulnerabilitiesAdded += 1;

        // Findings are globally deduplicated per (vulnerability, component).
        const inserted = await db
          .insert(findings)
          .values({
            organisationId: opts.organisationId,
            vulnerabilityId: vulnId,
            componentId: component.id,
          })
          .onConflictDoNothing({ target: [findings.vulnerabilityId, findings.componentId] })
          .returning({ id: findings.id });
        if (inserted.length > 0) findingsCreated += 1;
      }
    }
  }

  await db
    .update(analysisRuns)
    .set({
      finishedAt: new Date(),
      vulnerabilitiesAdded,
      findingsCreated,
    })
    .where(eq(analysisRuns.id, run.id));

  return {
    runId: run.id,
    vulnerabilitiesAdded,
    findingsCreated,
    componentsChecked: targets.length,
  };
}

// Convenience: re-run analysis when a new SBOM lands.
export async function analyseProjectVersion(
  organisationId: string,
  projectVersionId: string
): Promise<AnalysisResult> {
  const componentRows = await db.execute<{ component_id: string }>(sql`
    SELECT component_id FROM component_occurrences WHERE project_version_id = ${projectVersionId}
  `);
  const componentIds = componentRows.rows.map((r) => r.component_id);
  return runAnalysis({
    organisationId,
    trigger: "upload",
    componentIds,
  });
}
