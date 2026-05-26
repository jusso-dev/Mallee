import { and, count, eq, ilike, or, sql } from "drizzle-orm";
import { db } from "@/db";
import { components, findings, organisations, vulnerabilities } from "@/db/schema";

export async function publicComponentSearch(query: string) {
  const q = decodeURIComponent(query).trim();
  if (!q) return [];
  return db
    .select({
      componentId: components.id,
      name: components.name,
      version: components.version,
      purl: components.purl,
      ecosystem: components.ecosystem,
      licenseExpression: components.licenseExpression,
      findingCount: count(findings.id),
    })
    .from(components)
    .innerJoin(organisations, eq(organisations.id, components.organisationId))
    .leftJoin(findings, eq(findings.componentId, components.id))
    .where(
      and(
        sql`(${organisations.settings}->>'public_explore') = 'true'`,
        or(eq(components.purl, q), ilike(components.name, `%${q}%`))
      )
    )
    .groupBy(
      components.id,
      components.name,
      components.version,
      components.purl,
      components.ecosystem,
      components.licenseExpression
    )
    .limit(20);
}

export async function publicComponentDetail(query: string) {
  const [component] = await publicComponentSearch(query);
  if (!component) return null;
  const vulnRows = await db
    .select({
      sourceId: vulnerabilities.sourceId,
      aliases: vulnerabilities.aliases,
      severity: vulnerabilities.severity,
      references: vulnerabilities.references,
    })
    .from(findings)
    .innerJoin(vulnerabilities, eq(vulnerabilities.id, findings.vulnerabilityId))
    .where(eq(findings.componentId, component.componentId));
  const bySeverity = vulnRows.reduce<Record<string, number>>((acc, row) => {
    acc[row.severity] = (acc[row.severity] ?? 0) + 1;
    return acc;
  }, {});
  return {
    component,
    counts: bySeverity,
    vulnerabilities: vulnRows.map((row) => ({
      id: row.sourceId,
      cves: [row.sourceId, ...(Array.isArray(row.aliases) ? row.aliases : [])]
        .map(String)
        .filter((id) => /^CVE-/i.test(id)),
      severity: row.severity,
      references: Array.isArray(row.references) ? row.references.map(String) : [],
    })),
  };
}
