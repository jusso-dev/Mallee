import {
  type ComponentLookup,
  type LookupResult,
  type NormalisedRange,
  type NormalisedVulnerability,
  type Severity,
  type VulnSource,
  severityFromCvss,
} from "./interface";

const GHSA_ENDPOINT = "https://api.github.com/graphql";

type GhsaNode = {
  ghsaId: string;
  summary?: string | null;
  description?: string | null;
  severity?: string | null;
  cvss?: { score?: number | null; vectorString?: string | null } | null;
  cwes?: { nodes?: Array<{ cweId?: string | null }> };
  identifiers?: Array<{ type?: string | null; value?: string | null }>;
  references?: Array<{ url?: string | null }>;
  publishedAt?: string | null;
  updatedAt?: string | null;
  vulnerabilities?: {
    nodes?: Array<{
      package?: { ecosystem?: string | null; name?: string | null };
      vulnerableVersionRange?: string | null;
      firstPatchedVersion?: { identifier?: string | null } | null;
    }>;
  };
};

type GhsaResponse = {
  data?: {
    securityAdvisories?: {
      nodes?: GhsaNode[];
    };
  };
  errors?: Array<{ message?: string }>;
};

function ecosystemToGhsa(ecosystem?: string): string | null {
  if (!ecosystem) return null;
  const map: Record<string, string> = {
    npm: "NPM",
    pypi: "PIP",
    maven: "MAVEN",
    go: "GO",
    golang: "GO",
    nuget: "NUGET",
    rubygems: "RUBYGEMS",
    rust: "RUST",
    cargo: "RUST",
    composer: "COMPOSER",
  };
  return map[ecosystem.toLowerCase()] ?? null;
}

function severity(value?: string | null, score?: number | null): Severity {
  const lower = value?.toLowerCase();
  if (lower && ["none", "low", "medium", "high", "critical"].includes(lower)) {
    return lower as Severity;
  }
  return severityFromCvss(score);
}

function rangeFromNode(node: GhsaNode): NormalisedRange[] {
  return (node.vulnerabilities?.nodes ?? []).map((v) => ({
    ecosystem: v.package?.ecosystem?.toLowerCase() ?? null,
    purl: null,
    events: [
      { type: "introduced" as const, version: v.vulnerableVersionRange ?? "*" },
      ...(v.firstPatchedVersion?.identifier
        ? [{ type: "fixed" as const, version: v.firstPatchedVersion.identifier }]
        : []),
    ],
  }));
}

function compareVersions(left: string, right: string): number {
  const a = left.split(/[.-]/).map((p) => Number.parseInt(p, 10));
  const b = right.split(/[.-]/).map((p) => Number.parseInt(p, 10));
  const length = Math.max(a.length, b.length);
  for (let i = 0; i < length; i += 1) {
    const x = Number.isFinite(a[i]) ? a[i] : 0;
    const y = Number.isFinite(b[i]) ? b[i] : 0;
    if (x !== y) return x > y ? 1 : -1;
  }
  return 0;
}

function satisfiesVersion(version: string, range?: string | null): boolean {
  if (!range || range === "*" || range.toLowerCase() === "unknown") return true;
  return range
    .split(/\s*,\s*|\s+\|\|\s+/)
    .filter(Boolean)
    .every((part) => {
      const match = /^(<=|>=|<|>|=|~>|~|\^)?\s*v?([0-9][^\s,]*)$/.exec(part.trim());
      if (!match) return true;
      const [, op = "=", target] = match;
      const cmp = compareVersions(version, target);
      if (op === "<") return cmp < 0;
      if (op === "<=") return cmp <= 0;
      if (op === ">") return cmp > 0;
      if (op === ">=") return cmp >= 0;
      if (op === "=") return cmp === 0;
      if (op === "^" || op === "~" || op === "~>") return cmp >= 0;
      return true;
    });
}

function affectsVersion(node: GhsaNode, component: ComponentLookup): boolean {
  const vulns = node.vulnerabilities?.nodes ?? [];
  if (vulns.length === 0) return true;
  return vulns.some(
    (v) =>
      (!v.package?.name || v.package.name === component.name) &&
      satisfiesVersion(component.version, v.vulnerableVersionRange)
  );
}

export function normaliseGhsa(node: GhsaNode): NormalisedVulnerability {
  const aliases = (node.identifiers ?? [])
    .map((id) => id.value)
    .filter((value): value is string => Boolean(value && value !== node.ghsaId));
  return {
    source: "ghsa",
    sourceId: node.ghsaId,
    aliases,
    title: node.summary ?? null,
    description: node.description ?? null,
    cvssVector: node.cvss?.vectorString ?? null,
    cvssScore: node.cvss?.score ?? null,
    severity: severity(node.severity, node.cvss?.score),
    epssScore: null,
    epssPercentile: null,
    cwe: (node.cwes?.nodes ?? []).map((c) => c.cweId ?? "").filter(Boolean),
    publishedAt: node.publishedAt ? new Date(node.publishedAt) : null,
    modifiedAt: node.updatedAt ? new Date(node.updatedAt) : null,
    affectedRanges: rangeFromNode(node),
    references: (node.references ?? []).map((r) => r.url ?? "").filter(Boolean),
  };
}

export class GhsaSource implements VulnSource {
  readonly id = "ghsa" as const;

  async lookupComponent(c: ComponentLookup): Promise<LookupResult> {
    const ecosystem = ecosystemToGhsa(c.ecosystem);
    const token = process.env.GHSA_TOKEN ?? process.env.GITHUB_TOKEN;
    if (!ecosystem || !token) return { vulnerabilities: [] };

    // GitHub Security Advisory GraphQL query. Keep the shape close to the API
    // docs because these fields are rate-limit sensitive and easy to overfetch.
    const query = `
      query MalleeGhsaLookup($ecosystem: SecurityAdvisoryEcosystem!, $package: String!) {
        securityAdvisories(first: 50, ecosystem: $ecosystem, package: $package, orderBy: {field: UPDATED_AT, direction: DESC}) {
          nodes {
            ghsaId summary description severity publishedAt updatedAt
            cvss { score vectorString }
            identifiers { type value }
            references { url }
            cwes(first: 20) { nodes { cweId } }
            vulnerabilities(first: 20) {
              nodes {
                package { ecosystem name }
                vulnerableVersionRange
                firstPatchedVersion { identifier }
              }
            }
          }
        }
      }
    `;

    let response: Response;
    try {
      response = await fetch(GHSA_ENDPOINT, {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
          "user-agent": "mallee",
        },
        body: JSON.stringify({ query, variables: { ecosystem, package: c.name } }),
      });
    } catch (err) {
      console.warn("[ghsa] network error", err);
      return { vulnerabilities: [] };
    }
    if (!response.ok) {
      console.warn("[ghsa] non-ok response", response.status, await response.text());
      return { vulnerabilities: [] };
    }
    const json = (await response.json()) as GhsaResponse;
    if (json.errors?.length) {
      console.warn("[ghsa] graphql errors", json.errors.map((e) => e.message).join("; "));
      return { vulnerabilities: [] };
    }
    return {
      vulnerabilities: (json.data?.securityAdvisories?.nodes ?? [])
        .filter((node) => affectsVersion(node, c))
        .map(normaliseGhsa),
    };
  }
}

export const ghsaSource = new GhsaSource();
