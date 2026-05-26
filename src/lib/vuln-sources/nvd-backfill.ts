import { sql } from "drizzle-orm";
import { db } from "@/db";
import { vulnerabilities } from "@/db/schema";
import { applyEnrichment } from "@/lib/analysis/matcher";
import type { NormalisedVulnerability } from "./interface";

export async function backfillNvdEnrichment(): Promise<{
  checked: number;
  enriched: number;
}> {
  const rows = await db
    .select()
    .from(vulnerabilities)
    .where(sql`${vulnerabilities.sourceId} LIKE 'CVE-%' OR ${vulnerabilities.aliases}::text LIKE '%CVE-%'`);

  let enriched = 0;
  for (const row of rows) {
    const before = `${row.cvssVector ?? ""}:${row.cvssScore ?? ""}:${row.severity}`;
    await applyEnrichment(row.id, {
      source: row.source,
      sourceId: row.sourceId,
      aliases: Array.isArray(row.aliases) ? row.aliases.map(String) : [],
      title: row.title,
      description: row.description,
      cvssVector: row.cvssVector,
      cvssScore: row.cvssScore,
      severity: row.severity,
      epssScore: row.epssScore,
      epssPercentile: row.epssPercentile,
      cwe: Array.isArray(row.cwe) ? row.cwe.map(String) : [],
      publishedAt: row.publishedAt,
      modifiedAt: row.modifiedAt,
      affectedRanges: Array.isArray(row.affectedRanges) ? row.affectedRanges : [],
      references: Array.isArray(row.references) ? row.references.map(String) : [],
    } satisfies NormalisedVulnerability);
    const [after] = await db
      .select({
        cvssVector: vulnerabilities.cvssVector,
        cvssScore: vulnerabilities.cvssScore,
        severity: vulnerabilities.severity,
      })
      .from(vulnerabilities)
      .where(sql`${vulnerabilities.id} = ${row.id}`);
    const next = `${after?.cvssVector ?? ""}:${after?.cvssScore ?? ""}:${after?.severity ?? ""}`;
    if (next !== before) enriched += 1;
  }
  return { checked: rows.length, enriched };
}
