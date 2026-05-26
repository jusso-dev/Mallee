import { and, eq, inArray } from "drizzle-orm";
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
  projectVersionId: string,
  options: { externalSbomUrl?: string } = {}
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
      affectedRanges: vulnerabilities.affectedRanges,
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
      ? await db.select().from(findingAnalysis).where(inArray(findingAnalysis.findingId, findingIds))
      : [];
  const analysisByFinding = new Map<
    string,
    (typeof analyses)[number] & { firstIssued: Date; lastUpdated: Date }
  >();
  for (const a of analyses) {
    const existing = analysisByFinding.get(a.findingId);
    const firstIssued =
      existing && existing.firstIssued < a.updatedAt ? existing.firstIssued : a.updatedAt;
    const lastUpdated =
      existing && existing.lastUpdated > a.updatedAt ? existing.lastUpdated : a.updatedAt;
    if (!existing || existing.updatedAt < a.updatedAt) {
      analysisByFinding.set(a.findingId, { ...a, firstIssued, lastUpdated });
    } else {
      existing.firstIssued = firstIssued;
      existing.lastUpdated = lastUpdated;
    }
  }

  const vulns = rows.map((r) => {
    const analysis = analysisByFinding.get(r.findingId);
    const refTarget = r.componentPurl ?? `component:${r.componentName}@${r.componentVersion}`;
    const ranges = Array.isArray(r.affectedRanges) ? r.affectedRanges : [];
    const range = ranges
      .flatMap((item) =>
        typeof item === "object" && item && "events" in item && Array.isArray(item.events)
          ? item.events
          : []
      )
      .map((event) =>
        typeof event === "object" && event && "version" in event ? String(event.version) : ""
      )
      .filter(Boolean)
      .join(" ");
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
            firstIssued: analysis.firstIssued.toISOString(),
            lastUpdated: analysis.lastUpdated.toISOString(),
          }
        : undefined,
      affects: [
        {
          ref: refTarget,
          versions: [
            range
              ? { range }
              : {
                  version: r.componentVersion,
                },
          ],
        },
      ],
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
        ...(options.externalSbomUrl
          ? {
              externalReferences: [
                {
                  type: "bom",
                  url: options.externalSbomUrl,
                },
              ],
            }
          : {}),
      },
    },
    vulnerabilities: vulns,
  };
}

export function vexToXml(doc: Record<string, unknown>): string {
  const vulnerabilities = Array.isArray(doc.vulnerabilities) ? doc.vulnerabilities : [];
  const meta = doc.metadata as Record<string, unknown>;
  const component = meta.component as Record<string, unknown>;
  return `<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.5" serialNumber="${xml(String(doc.serialNumber))}" version="${xml(String(doc.version ?? 1))}">
  <metadata>
    <timestamp>${xml(String(meta.timestamp))}</timestamp>
    <tools><tool><vendor>Mallee</vendor><name>mallee</name><version>0.1.0</version></tool></tools>
    <component type="application"><name>${xml(String(component.name))}</name><version>${xml(String(component.version))}</version></component>
  </metadata>
  <vulnerabilities>
${vulnerabilities.map(vulnToXml).join("\n")}
  </vulnerabilities>
</bom>`;
}

function vulnToXml(value: unknown): string {
  const v = value as Record<string, unknown>;
  const ratings = Array.isArray(v.ratings) ? v.ratings : [];
  const affects = Array.isArray(v.affects) ? v.affects : [];
  const analysis = v.analysis as Record<string, unknown> | undefined;
  return `    <vulnerability>
      <id>${xml(String(v.id))}</id>
      <source><name>${xml(String((v.source as { name?: string })?.name ?? "Mallee"))}</name></source>
${ratings
  .map((rating) => {
    const r = rating as Record<string, unknown>;
    return `      <ratings><rating><score>${xml(String(r.score))}</score><severity>${xml(String(r.severity))}</severity>${r.method ? `<method>${xml(String(r.method))}</method>` : ""}${r.vector ? `<vector>${xml(String(r.vector))}</vector>` : ""}</rating></ratings>`;
  })
  .join("\n")}
${v.description ? `      <description>${xml(String(v.description))}</description>` : ""}
${analysis ? analysisToXml(analysis) : ""}
      <affects>
${affects
  .map((affect) => {
    const a = affect as Record<string, unknown>;
    const versions = Array.isArray(a.versions) ? a.versions : [];
    return `        <target><ref>${xml(String(a.ref))}</ref>${versions
      .map((version) => {
        const ver = version as Record<string, unknown>;
        return `<versions><version${ver.range ? ` range="${xml(String(ver.range))}"` : ""}>${xml(String(ver.version ?? ""))}</version></versions>`;
      })
      .join("")}</target>`;
  })
  .join("\n")}
      </affects>
    </vulnerability>`;
}

function analysisToXml(analysis: Record<string, unknown>): string {
  const responses = Array.isArray(analysis.response) ? analysis.response : [];
  return `      <analysis>
        <state>${xml(String(analysis.state))}</state>
${analysis.justification ? `        <justification>${xml(String(analysis.justification))}</justification>` : ""}
${responses.map((r) => `        <response>${xml(String(r))}</response>`).join("\n")}
${analysis.detail ? `        <detail>${xml(String(analysis.detail))}</detail>` : ""}
${analysis.firstIssued ? `        <firstIssued>${xml(String(analysis.firstIssued))}</firstIssued>` : ""}
${analysis.lastUpdated ? `        <lastUpdated>${xml(String(analysis.lastUpdated))}</lastUpdated>` : ""}
      </analysis>`;
}

function xml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function cryptoRandomUuid(): string {
  // crypto.randomUUID exists in Node 18+ globally.
  return globalThis.crypto.randomUUID();
}
