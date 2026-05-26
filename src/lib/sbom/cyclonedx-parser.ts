/**
 * CycloneDX SBOM parser.
 *
 * Mallee consumes SBOMs in CycloneDX JSON or XML form. We pull out the
 * minimum we need to populate components and component_occurrences, and
 * leave a clean seam for an SPDX parser to be added behind the same
 * `ParsedSbom` shape.
 */

export type ParsedComponent = {
  name: string;
  version: string;
  purl: string | null;
  cpe: string | null;
  ecosystem: string | null;
  licenseExpression: string | null;
  licenseId: string | null;
  hashes: Record<string, string>;
  description: string | null;
  bomRef: string | null;
};

export type ParsedDependency = {
  ref: string;
  dependsOn: string[];
};

export type ParsedSbom = {
  format: "cyclonedx" | "spdx";
  specVersion: string;
  components: ParsedComponent[];
  dependencies: ParsedDependency[];
  rootRef: string | null;
};

const PURL_ECOSYSTEM_MAP: Record<string, string> = {
  npm: "npm",
  pypi: "pypi",
  maven: "maven",
  cargo: "cargo",
  golang: "go",
  go: "go",
  nuget: "nuget",
  gem: "rubygems",
  composer: "packagist",
  apk: "alpine",
  deb: "debian",
  rpm: "redhat",
};

export function ecosystemFromPurl(purl: string | null): string | null {
  if (!purl) return null;
  const match = /^pkg:([^/]+)\//.exec(purl);
  if (!match) return null;
  const type = match[1].toLowerCase();
  return PURL_ECOSYSTEM_MAP[type] ?? type;
}

function extractLicense(licenseField: unknown): {
  expression: string | null;
  id: string | null;
} {
  if (!licenseField) return { expression: null, id: null };
  if (Array.isArray(licenseField)) {
    const ids: string[] = [];
    let expression: string | null = null;
    for (const entry of licenseField) {
      if (entry?.expression) expression = String(entry.expression);
      if (entry?.license?.id) ids.push(String(entry.license.id));
      if (entry?.license?.name) ids.push(String(entry.license.name));
    }
    return {
      expression: expression ?? (ids.length ? ids.join(" AND ") : null),
      id: ids[0] ?? null,
    };
  }
  if (typeof licenseField === "object") {
    const obj = licenseField as Record<string, unknown>;
    if (typeof obj.expression === "string") {
      return { expression: obj.expression, id: null };
    }
  }
  return { expression: null, id: null };
}

function parseHashes(hashesField: unknown): Record<string, string> {
  if (!Array.isArray(hashesField)) return {};
  const result: Record<string, string> = {};
  for (const h of hashesField) {
    if (h && typeof h === "object" && "alg" in h && "content" in h) {
      result[String(h.alg)] = String(h.content);
    }
  }
  return result;
}

function parseJsonComponent(c: Record<string, unknown>): ParsedComponent {
  const purl = typeof c.purl === "string" ? c.purl : null;
  const { expression, id } = extractLicense(c.licenses);
  return {
    name: String(c.name ?? "unknown"),
    version: String(c.version ?? "0.0.0"),
    purl,
    cpe: typeof c.cpe === "string" ? c.cpe : null,
    ecosystem: ecosystemFromPurl(purl),
    licenseExpression: expression,
    licenseId: id,
    hashes: parseHashes(c.hashes),
    description: typeof c.description === "string" ? c.description : null,
    bomRef: typeof c["bom-ref"] === "string" ? (c["bom-ref"] as string) : null,
  };
}

function parseJsonDependency(d: Record<string, unknown>): ParsedDependency {
  const dependsOn = Array.isArray(d.dependsOn)
    ? (d.dependsOn as unknown[]).map((x) =>
        typeof x === "string" ? x : (x as { ref?: string })?.ref ?? ""
      ).filter(Boolean)
    : [];
  return {
    ref: String(d.ref ?? ""),
    dependsOn,
  };
}

export function parseCycloneDxJson(raw: string): ParsedSbom {
  const doc = JSON.parse(raw) as Record<string, unknown>;
  const specVersion = String(doc.specVersion ?? "1.5");
  const componentsRaw = Array.isArray(doc.components) ? doc.components : [];
  const dependenciesRaw = Array.isArray(doc.dependencies) ? doc.dependencies : [];

  const components = componentsRaw.map((c) =>
    parseJsonComponent(c as Record<string, unknown>)
  );
  const dependencies = dependenciesRaw.map((d) =>
    parseJsonDependency(d as Record<string, unknown>)
  );

  const metadata = doc.metadata as Record<string, unknown> | undefined;
  const rootRef =
    metadata && typeof metadata === "object" && metadata.component
      ? ((metadata.component as Record<string, unknown>)["bom-ref"] as string) ?? null
      : null;

  return {
    format: "cyclonedx",
    specVersion,
    components,
    dependencies,
    rootRef,
  };
}

/**
 * Very small XML extractor. CycloneDX XML is well structured but full XML
 * parsing pulls a dependency for little benefit here, so we strip namespaces
 * and pick out component elements with regex. Good enough for the MVP, and
 * a TODO marker is left to swap in a proper parser when SPDX import lands.
 */
export function parseCycloneDxXml(raw: string): ParsedSbom {
  const specMatch = /<bom[^>]*specVersion\s*=\s*"([^"]+)"/i.exec(raw);
  const specVersion = specMatch?.[1] ?? "1.5";

  const components: ParsedComponent[] = [];
  const componentRegex = /<component[\s\S]*?<\/component>/gi;
  let match: RegExpExecArray | null;
  while ((match = componentRegex.exec(raw)) !== null) {
    const block = match[0];
    const name = /<name>([\s\S]*?)<\/name>/i.exec(block)?.[1]?.trim() ?? "unknown";
    const version = /<version>([\s\S]*?)<\/version>/i.exec(block)?.[1]?.trim() ?? "0.0.0";
    const purl = /<purl>([\s\S]*?)<\/purl>/i.exec(block)?.[1]?.trim() ?? null;
    const cpe = /<cpe>([\s\S]*?)<\/cpe>/i.exec(block)?.[1]?.trim() ?? null;
    const description = /<description>([\s\S]*?)<\/description>/i.exec(block)?.[1]?.trim() ?? null;
    const bomRef = /bom-ref\s*=\s*"([^"]+)"/i.exec(block)?.[1] ?? null;
    const licenseId = /<license>[\s\S]*?<id>([\s\S]*?)<\/id>[\s\S]*?<\/license>/i
      .exec(block)?.[1]
      ?.trim() ?? null;
    const expression = /<expression>([\s\S]*?)<\/expression>/i.exec(block)?.[1]?.trim() ?? null;
    components.push({
      name,
      version,
      purl,
      cpe,
      ecosystem: ecosystemFromPurl(purl),
      licenseExpression: expression ?? licenseId,
      licenseId,
      hashes: {},
      description,
      bomRef,
    });
  }

  // Dependency graph parsing kept minimal for the MVP.
  const dependencies: ParsedDependency[] = [];
  const depRegex = /<dependency\s+ref\s*=\s*"([^"]+)"[\s\S]*?<\/dependency>/gi;
  while ((match = depRegex.exec(raw)) !== null) {
    const ref = match[1];
    const dependsOn: string[] = [];
    const inner = match[0];
    const innerRegex = /<dependency\s+ref\s*=\s*"([^"]+)"\s*\/?/gi;
    let inner2: RegExpExecArray | null;
    while ((inner2 = innerRegex.exec(inner)) !== null) {
      if (inner2[1] !== ref) dependsOn.push(inner2[1]);
    }
    dependencies.push({ ref, dependsOn });
  }

  return {
    format: "cyclonedx",
    specVersion,
    components,
    dependencies,
    rootRef: null,
  };
}

export function parseCycloneDx(raw: string, contentType?: string): ParsedSbom {
  const trimmed = raw.trimStart();
  if (contentType?.includes("xml") || trimmed.startsWith("<")) {
    return parseCycloneDxXml(raw);
  }
  return parseCycloneDxJson(raw);
}

/**
 * Walk the dependency graph from the root and mark which bom-refs are
 * direct dependencies of the project, along with their dependency paths.
 */
export function computeDependencyPaths(
  sbom: ParsedSbom
): Map<string, { isDirect: boolean; path: string[] }> {
  const result = new Map<string, { isDirect: boolean; path: string[] }>();
  if (!sbom.rootRef) return result;

  const adjacency = new Map<string, string[]>();
  for (const dep of sbom.dependencies) {
    adjacency.set(dep.ref, dep.dependsOn);
  }

  const visit = (ref: string, path: string[], depth: number) => {
    if (depth > 50) return; // guard against cycles
    const children = adjacency.get(ref) ?? [];
    for (const child of children) {
      const childPath = [...path, child];
      const existing = result.get(child);
      if (!existing || existing.path.length > childPath.length) {
        result.set(child, {
          isDirect: depth === 0,
          path: childPath,
        });
      }
      visit(child, childPath, depth + 1);
    }
  };

  visit(sbom.rootRef, [], 0);
  return result;
}
