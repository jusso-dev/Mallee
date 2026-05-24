import { and, eq } from "drizzle-orm";
import { db } from "@/db";
import {
  components,
  componentOccurrences,
  findingAnalysis,
  findings,
  projectVersions,
  projects,
  vulnerabilities,
} from "@/db/schema";

/**
 * Export a CycloneDX VEX document for a project version.
 *
 * Each finding present on the version becomes a CycloneDX vulnerability
 * entry, with the latest analysis verdict carried through in the
 * vulnerability.analysis block.
 */
export async function exportVexForVersion(
  organisationId: string,
  projectVersionId: string
): Promise<Record<string, unknown>> {
  const [version] = await db
    .select({
      versionId: projectVersions.id,
      label: projectVersions.version,
      projectName: projects.name,
    })
    .from(projectVersions)
    .innerJoin(projects, eq(projects.id, projectVersions.projectId))
    .where(eq(projectVersions.id, projectVersionId));

  if (!version) throw new Error("project version not found");

  const rows = await db
    .select({
      findingId: findings.id,
      vulnerabilityId: vulnerabilities.id,
      source: vulnerabilities.source,
      sourceId: vulnerabilities.sourceId,
      title: vulnerabilities.title,
      description: vulnerabilities.description,
      cvssVector: vulnerabilities.cvssVector,
      cvssScore: vulnerabilities.cvssScore,
      severity: vulnerabilities.severity,
      componentName: components.name,
      componentVersion: components.version,
      componentPurl: components.purl,
    })
    .from(findings)
    .innerJoin(vulnerabilities, eq(vulnerabilities.id, findings.vulnerabilityId))
    .innerJoin(components, eq(components.id, findings.componentId))
    .innerJoin(componentOccurrences, eq(componentOccurrences.componentId, components.id))
    .where(
      and(
        eq(findings.organisationId, organisationId),
        eq(componentOccurrences.projectVersionId, projectVersionId)
      )
    );

  const findingIds = rows.map((r) => r.findingId);
  const analyses =
    findingIds.length > 0
      ? await db.select().from(findingAnalysis).where(eq(findingAnalysis.findingId, findingIds[0]))
      : [];
  const analysisByFinding = new Map<string, (typeof analyses)[number]>();
  for (const a of analyses) {
    const existing = analysisByFinding.get(a.findingId);
    if (!existing || existing.updatedAt < a.updatedAt) analysisByFinding.set(a.findingId, a);
  }

  const vulns = rows.map((r) => {
    const analysis = analysisByFinding.get(r.findingId);
    const refTarget = `pkg:${r.componentPurl ?? `${r.componentName}@${r.componentVersion}`}`;
    return {
      id: r.sourceId,
      source: { name: r.source.toUpperCase() },
      ratings: r.cvssScore
        ? [
            {
              source: { name: r.source.toUpperCase() },
              score: r.cvssScore,
              severity: r.severity,
              method: r.cvssVector ? "CVSSv3" : undefined,
              vector: r.cvssVector ?? undefined,
            },
          ]
        : undefined,
      description: r.description ?? r.title ?? undefined,
      analysis: analysis
        ? {
            state: analysis.state,
            justification: analysis.justification ?? undefined,
            response: analysis.response ? [analysis.response] : undefined,
            detail: analysis.detail ?? undefined,
          }
        : undefined,
      affects: [{ ref: refTarget }],
    };
  });

  return {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    serialNumber: `urn:uuid:${cryptoRandomUuid()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: [{ vendor: "Mallee", name: "mallee", version: "0.1.0" }],
      component: {
        type: "application",
        name: version.projectName,
        version: version.label,
      },
    },
    vulnerabilities: vulns,
  };
}

function cryptoRandomUuid(): string {
  // crypto.randomUUID exists in Node 18+ globally.
  return globalThis.crypto.randomUUID();
}
