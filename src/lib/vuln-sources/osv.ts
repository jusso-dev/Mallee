import {
  type ComponentLookup,
  type LookupResult,
  type NormalisedRange,
  type NormalisedVulnerability,
  type VulnSource,
  severityFromCvss,
} from "./interface";

const OSV_BASE = process.env.OSV_API_URL ?? "https://api.osv.dev/v1";

type OsvSeverity = { type: string; score: string };
type OsvEvent = { introduced?: string; fixed?: string; last_affected?: string };
type OsvAffected = {
  package?: { ecosystem?: string; name?: string; purl?: string };
  ranges?: Array<{ type?: string; events?: OsvEvent[] }>;
  versions?: string[];
};
type OsvReference = { url?: string };
type OsvVuln = {
  id: string;
  aliases?: string[];
  summary?: string;
  details?: string;
  severity?: OsvSeverity[];
  database_specific?: {
    severity?: string;
    cwe_ids?: string[];
  };
  published?: string;
  modified?: string;
  affected?: OsvAffected[];
  references?: OsvReference[];
};

function pickCvss(sev?: OsvSeverity[]): { vector: string | null; score: number | null } {
  if (!sev) return { vector: null, score: null };
  // Prefer CVSS_V3 over CVSS_V2
  const v3 = sev.find((s) => s.type?.toUpperCase() === "CVSS_V3");
  const v2 = sev.find((s) => s.type?.toUpperCase() === "CVSS_V2");
  const chosen = v3 ?? v2;
  if (!chosen) return { vector: null, score: null };
  // OSV often encodes the score as the vector string. Extract base score.
  const baseMatch = /CVSS:[\d.]+\/([^/]+\/)*?$/i.exec(chosen.score);
  const score = baseMatch ? null : Number(chosen.score);
  return {
    vector: chosen.score,
    score: Number.isFinite(score) ? (score as number) : null,
  };
}

function normaliseRanges(affected?: OsvAffected[]): NormalisedRange[] {
  if (!affected) return [];
  return affected.map((a) => {
    const events: NormalisedRange["events"] = [];
    for (const r of a.ranges ?? []) {
      for (const e of r.events ?? []) {
        if (e.introduced) events.push({ type: "introduced", version: e.introduced });
        if (e.fixed) events.push({ type: "fixed", version: e.fixed });
        if (e.last_affected) events.push({ type: "last_affected", version: e.last_affected });
      }
    }
    return {
      ecosystem: a.package?.ecosystem ?? null,
      purl: a.package?.purl ?? null,
      events,
    };
  });
}

function severityFromOsv(v: OsvVuln, score: number | null): NormalisedVulnerability["severity"] {
  const explicit = v.database_specific?.severity?.toLowerCase();
  if (explicit && ["none", "low", "medium", "high", "critical"].includes(explicit)) {
    return explicit as NormalisedVulnerability["severity"];
  }
  return severityFromCvss(score);
}

function normalise(v: OsvVuln): NormalisedVulnerability {
  const { vector, score } = pickCvss(v.severity);
  return {
    source: "osv",
    sourceId: v.id,
    aliases: v.aliases ?? [],
    title: v.summary ?? null,
    description: v.details ?? null,
    cvssVector: vector,
    cvssScore: score,
    severity: severityFromOsv(v, score),
    epssScore: null,
    epssPercentile: null,
    cwe: v.database_specific?.cwe_ids ?? [],
    publishedAt: v.published ? new Date(v.published) : null,
    modifiedAt: v.modified ? new Date(v.modified) : null,
    affectedRanges: normaliseRanges(v.affected),
    references: (v.references ?? []).map((r) => r.url ?? "").filter(Boolean),
  };
}

export class OsvSource implements VulnSource {
  readonly id = "osv" as const;

  async lookupComponent(c: ComponentLookup): Promise<LookupResult> {
    const body: Record<string, unknown> = {
      version: c.version,
    };

    if (c.purl) {
      body.package = { purl: c.purl };
    } else if (c.ecosystem) {
      body.package = { name: c.name, ecosystem: ecosystemToOsv(c.ecosystem) };
    } else {
      // OSV requires either purl or ecosystem; nothing else to do.
      return { vulnerabilities: [] };
    }

    let response: Response;
    try {
      response = await fetch(`${OSV_BASE}/query`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
    } catch (err) {
      console.warn("[osv] network error", err);
      return { vulnerabilities: [] };
    }

    if (!response.ok) {
      console.warn("[osv] non-ok response", response.status, await response.text());
      return { vulnerabilities: [] };
    }

    const json = (await response.json()) as { vulns?: OsvVuln[] };
    return { vulnerabilities: (json.vulns ?? []).map(normalise) };
  }
}

function ecosystemToOsv(ecosystem: string): string {
  const map: Record<string, string> = {
    npm: "npm",
    pypi: "PyPI",
    maven: "Maven",
    cargo: "crates.io",
    go: "Go",
    nuget: "NuGet",
    rubygems: "RubyGems",
    packagist: "Packagist",
    alpine: "Alpine",
    debian: "Debian",
    redhat: "Red Hat",
  };
  return map[ecosystem] ?? ecosystem;
}

export const osvSource = new OsvSource();
