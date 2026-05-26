/**
 * Vulnerability source interface.
 *
 * Each source (OSV, GHSA, NVD, ...) implements this. The analysis engine
 * speaks to the registry, never to a source directly, so a new source can
 * be added without touching the engine.
 */

export type Severity = "none" | "low" | "medium" | "high" | "critical";

export type NormalisedRange = {
  ecosystem: string | null;
  purl: string | null;
  events: Array<{ type: "introduced" | "fixed" | "last_affected"; version: string }>;
};

export type NormalisedVulnerability = {
  source: "osv" | "ghsa" | "nvd";
  sourceId: string;
  aliases: string[];
  title: string | null;
  description: string | null;
  cvssVector: string | null;
  cvssScore: number | null;
  severity: Severity;
  epssScore: number | null;
  epssPercentile: number | null;
  cwe: string[];
  publishedAt: Date | null;
  modifiedAt: Date | null;
  affectedRanges: NormalisedRange[];
  references: string[];
};

export type LookupResult = {
  vulnerabilities: NormalisedVulnerability[];
};

export type ComponentLookup = {
  purl?: string;
  name: string;
  version: string;
  ecosystem?: string;
};

export interface VulnSource {
  readonly id: "osv" | "ghsa" | "nvd";

  /** Look up vulnerabilities affecting a specific component. */
  lookupComponent(c: ComponentLookup): Promise<LookupResult>;

  /** Enrich an already matched vulnerability without creating a new finding. */
  enrich?(vuln: NormalisedVulnerability): Promise<Partial<NormalisedVulnerability>>;

  /** Pull all vulnerabilities modified since the given timestamp. */
  modifiedSince?(since: Date): Promise<NormalisedVulnerability[]>;
}

export function severityFromCvss(score: number | null | undefined): Severity {
  if (score == null) return "none";
  if (score >= 9.0) return "critical";
  if (score >= 7.0) return "high";
  if (score >= 4.0) return "medium";
  if (score > 0) return "low";
  return "none";
}
