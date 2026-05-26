import {
  type ComponentLookup,
  type LookupResult,
  type NormalisedVulnerability,
  type Severity,
  type VulnSource,
  severityFromCvss,
} from "./interface";

const NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const SEVERITY_RANK: Record<Severity, number> = {
  none: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

type NvdMetric = {
  cvssData?: {
    vectorString?: string;
    baseScore?: number;
    baseSeverity?: string;
  };
};
type NvdMetrics = {
  cvssMetricV40?: NvdMetric[];
  cvssMetricV31?: NvdMetric[];
  cvssMetricV30?: NvdMetric[];
  cvssMetricV2?: NvdMetric[];
};
type NvdResponse = {
  vulnerabilities?: Array<{
    cve?: {
      id?: string;
      metrics?: NvdMetrics;
    };
  }>;
};

function cveIds(vuln: NormalisedVulnerability): string[] {
  return [vuln.sourceId, ...vuln.aliases].filter((id) => /^CVE-\d{4}-\d{4,}$/i.test(id));
}

function pickMetric(metrics?: NvdMetrics): NvdMetric | null {
  return (
    metrics?.cvssMetricV40?.[0] ??
    metrics?.cvssMetricV31?.[0] ??
    metrics?.cvssMetricV30?.[0] ??
    metrics?.cvssMetricV2?.[0] ??
    null
  );
}

export class NvdSource implements VulnSource {
  readonly id = "nvd" as const;
  private lastRequest = 0;

  async lookupComponent(_c: ComponentLookup): Promise<LookupResult> {
    return { vulnerabilities: [] };
  }

  async enrich(vuln: NormalisedVulnerability): Promise<Partial<NormalisedVulnerability>> {
    const cve = cveIds(vuln)[0];
    if (!cve) return {};
    const apiKey = process.env.NVD_API_KEY;
    const minDelay = apiKey ? 700 : 6500;
    const wait = Math.max(0, this.lastRequest + minDelay - Date.now());
    if (wait > 0) await new Promise((resolve) => setTimeout(resolve, wait));
    this.lastRequest = Date.now();

    for (let attempt = 0; attempt < 3; attempt += 1) {
      let response: Response;
      try {
        response = await fetch(`${NVD_BASE}?cveId=${encodeURIComponent(cve)}`, {
          headers: {
            ...(apiKey ? { apiKey } : {}),
            "user-agent": "mallee",
          },
        });
      } catch (err) {
        console.warn("[nvd] network error", err);
        return {};
      }
      if (response.status === 429 || response.status >= 500) {
        await new Promise((resolve) => setTimeout(resolve, 1000 * (attempt + 1)));
        continue;
      }
      if (!response.ok) {
        console.warn("[nvd] non-ok response", response.status, await response.text());
        return {};
      }
      const json = (await response.json()) as NvdResponse;
      const metric = pickMetric(json.vulnerabilities?.[0]?.cve?.metrics);
      const score = metric?.cvssData?.baseScore ?? null;
      const vector = metric?.cvssData?.vectorString ?? null;
      const nextSeverity = severityFromCvss(score);
      const shouldUse =
        score != null &&
        (vuln.cvssScore == null ||
          score > vuln.cvssScore ||
          SEVERITY_RANK[nextSeverity] > SEVERITY_RANK[vuln.severity]);
      if (!shouldUse) return {};
      return {
        cvssScore: score,
        cvssVector: vector,
        severity:
          SEVERITY_RANK[nextSeverity] > SEVERITY_RANK[vuln.severity]
            ? nextSeverity
            : vuln.severity,
      };
    }
    console.warn("[nvd] rate limit or server errors persisted for", cve);
    return {};
  }
}

export const nvdSource = new NvdSource();
