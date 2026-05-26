import { gunzipSync } from "node:zlib";
import { inArray, sql } from "drizzle-orm";
import { db } from "@/db";
import { vulnerabilities } from "@/db/schema";

const EPSS_URL =
  process.env.EPSS_URL ?? "https://epss.cyentia.com/epss_scores-current.csv.gz";

type EpssEntry = {
  score: number;
  percentile: number;
};

function vulnCves(row: { sourceId: string; aliases: unknown }): string[] {
  const aliases = Array.isArray(row.aliases) ? row.aliases : [];
  return [row.sourceId, ...aliases]
    .map(String)
    .filter((id) => /^CVE-\d{4}-\d{4,}$/i.test(id.toUpperCase()))
    .map((id) => id.toUpperCase());
}

function parseEpssCsv(csv: string): Map<string, EpssEntry> {
  const result = new Map<string, EpssEntry>();
  for (const line of csv.split(/\r?\n/)) {
    if (!line || line.startsWith("#") || line.startsWith("cve,")) continue;
    const [cve, score, percentile] = line.split(",");
    const parsedScore = Number(score);
    const parsedPercentile = Number(percentile);
    if (/^CVE-\d{4}-\d{4,}$/i.test(cve) && Number.isFinite(parsedScore)) {
      result.set(cve.toUpperCase(), {
        score: parsedScore,
        percentile: Number.isFinite(parsedPercentile) ? parsedPercentile : 0,
      });
    }
  }
  return result;
}

async function downloadEpss(): Promise<Map<string, EpssEntry>> {
  const response = await fetch(EPSS_URL, { headers: { "user-agent": "mallee" } });
  if (!response.ok) throw new Error(`EPSS download failed: ${response.status}`);
  const body = Buffer.from(await response.arrayBuffer());
  const csv = EPSS_URL.endsWith(".gz") ? gunzipSync(body).toString("utf8") : body.toString("utf8");
  return parseEpssCsv(csv);
}

export async function updateEpssScores(): Promise<{
  checked: number;
  updated: number;
}> {
  let scores: Map<string, EpssEntry>;
  try {
    scores = await downloadEpss();
  } catch (err) {
    console.warn("[epss] refresh failed", err);
    return { checked: 0, updated: 0 };
  }

  const rows = await db
    .select({
      id: vulnerabilities.id,
      sourceId: vulnerabilities.sourceId,
      aliases: vulnerabilities.aliases,
    })
    .from(vulnerabilities)
    .where(sql`${vulnerabilities.sourceId} LIKE 'CVE-%' OR ${vulnerabilities.aliases}::text LIKE '%CVE-%'`);

  let updated = 0;
  for (const row of rows) {
    const entry = vulnCves(row)
      .map((cve) => scores.get(cve))
      .find(Boolean);
    if (!entry) continue;
    await db
      .update(vulnerabilities)
      .set({ epssScore: entry.score, epssPercentile: entry.percentile })
      .where(inArray(vulnerabilities.id, [row.id]));
    updated += 1;
  }
  return { checked: rows.length, updated };
}
