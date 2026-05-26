import {
  ecosystemFromPurl,
  type ParsedComponent,
  type ParsedDependency,
  type ParsedSbom,
} from "./cyclonedx-parser";

type SpdxPackage = {
  SPDXID?: string;
  spdxId?: string;
  name?: string;
  versionInfo?: string;
  externalRefs?: Array<{
    referenceCategory?: string;
    referenceType?: string;
    referenceLocator?: string;
  }>;
  checksums?: Array<{ algorithm?: string; checksumValue?: string }>;
  licenseConcluded?: string;
  licenseDeclared?: string;
  description?: string;
};

type SpdxRelationship = {
  spdxElementId?: string;
  relationshipType?: string;
  relatedSpdxElement?: string;
};

function cleanSpdxValue(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (!trimmed || trimmed === "NOASSERTION" || trimmed === "NONE") return null;
  return trimmed;
}

function splitLicense(value: string | null): { expression: string | null; id: string | null } {
  if (!value) return { expression: null, id: null };
  const id = /^[A-Za-z0-9-.+]+$/.test(value) ? value : null;
  return { expression: value, id };
}

function packagePurl(pkg: SpdxPackage): string | null {
  const refs = pkg.externalRefs ?? [];
  const purl = refs.find(
    (r) =>
      r.referenceCategory === "PACKAGE-MANAGER" &&
      r.referenceType?.toLowerCase() === "purl" &&
      r.referenceLocator
  );
  return purl?.referenceLocator ?? null;
}

function parsePackage(pkg: SpdxPackage): ParsedComponent {
  const purl = packagePurl(pkg);
  const concluded = cleanSpdxValue(pkg.licenseConcluded);
  const declared = cleanSpdxValue(pkg.licenseDeclared);
  const license = splitLicense(concluded ?? declared);
  const hashes: Record<string, string> = {};
  for (const checksum of pkg.checksums ?? []) {
    if (checksum.algorithm && checksum.checksumValue) {
      hashes[checksum.algorithm] = checksum.checksumValue;
    }
  }

  return {
    name: pkg.name ?? "unknown",
    version: cleanSpdxValue(pkg.versionInfo) ?? "0.0.0",
    purl,
    cpe: null,
    ecosystem: ecosystemFromPurl(purl),
    licenseExpression: license.expression,
    licenseId: license.id,
    hashes,
    description: cleanSpdxValue(pkg.description),
    bomRef: pkg.SPDXID ?? pkg.spdxId ?? null,
  };
}

export function parseSpdxJson(raw: string): ParsedSbom {
  const doc = JSON.parse(raw) as {
    spdxVersion?: string;
    SPDXID?: string;
    packages?: SpdxPackage[];
    relationships?: SpdxRelationship[];
  };
  const components = (doc.packages ?? [])
    .filter((pkg) => cleanSpdxValue(pkg.name) && (pkg.SPDXID ?? pkg.spdxId) !== "SPDXRef-DOCUMENT")
    .map(parsePackage);
  const componentRefs = new Set(components.map((c) => c.bomRef).filter(Boolean) as string[]);
  const dependencies: ParsedDependency[] = [];
  for (const rel of doc.relationships ?? []) {
    if (rel.relationshipType !== "DEPENDS_ON") continue;
    const from = rel.spdxElementId ?? "";
    const to = rel.relatedSpdxElement ?? "";
    if (!from || !to) continue;
    dependencies.push({ ref: from, dependsOn: [to] });
  }
  const rootRel = (doc.relationships ?? []).find(
    (rel) =>
      rel.relationshipType === "DESCRIBES" &&
      (rel.spdxElementId === "SPDXRef-DOCUMENT" || rel.spdxElementId === doc.SPDXID) &&
      rel.relatedSpdxElement &&
      componentRefs.has(rel.relatedSpdxElement)
  );

  return {
    format: "spdx",
    specVersion: (doc.spdxVersion ?? "SPDX-2.3").replace(/^SPDX-/i, ""),
    components,
    dependencies: collapseDependencies(dependencies),
    rootRef: rootRel?.relatedSpdxElement ?? null,
  };
}

function parseTagValue(raw: string): Record<string, string[]>[] {
  const packages: Record<string, string[]>[] = [];
  let current: Record<string, string[]> | null = null;
  let relationshipBucket: Record<string, string[]> = {};
  for (const line of raw.split(/\r?\n/)) {
    const match = /^([^:#][^:]*):\s*(.*)$/.exec(line);
    if (!match) continue;
    const [, key, value] = match;
    if (key === "PackageName") {
      current = {};
      packages.push(current);
    }
    const target =
      current &&
      (key.startsWith("Package") || key === "SPDXID" || key === "ExternalRef" || key === "PackageChecksum")
        ? current
        : relationshipBucket;
    target[key] ??= [];
    target[key].push(value);
  }
  packages.push(relationshipBucket);
  return packages;
}

export function parseSpdxTagValue(raw: string): ParsedSbom {
  const buckets = parseTagValue(raw);
  const packages = buckets
    .filter((b) => b.PackageName)
    .map((b): SpdxPackage => ({
      SPDXID: b.SPDXID?.[0],
      name: b.PackageName?.[0],
      versionInfo: b.PackageVersion?.[0],
      licenseConcluded: b.PackageLicenseConcluded?.[0],
      licenseDeclared: b.PackageLicenseDeclared?.[0],
      description: b.PackageDescription?.[0],
      externalRefs: (b.ExternalRef ?? []).map((ref) => {
        const [, category, type, locator] = /^(\S+)\s+(\S+)\s+(.+)$/.exec(ref) ?? [];
        return { referenceCategory: category, referenceType: type, referenceLocator: locator };
      }),
      checksums: (b.PackageChecksum ?? []).map((checksum) => {
        const [, algorithm, checksumValue] = /^([^:]+):\s*(.+)$/.exec(checksum) ?? [];
        return { algorithm, checksumValue };
      }),
    }));
  const relationships: ParsedDependency[] = [];
  for (const rel of buckets.flatMap((b) => b.Relationship ?? [])) {
    const [, from, type, to] = /^(\S+)\s+(\S+)\s+(\S+)$/.exec(rel) ?? [];
    if (type === "DEPENDS_ON") relationships.push({ ref: from, dependsOn: [to] });
  }
  const described = buckets
    .flatMap((b) => b.Relationship ?? [])
    .map((rel) => /^(\S+)\s+DESCRIBES\s+(\S+)$/.exec(rel)?.[2])
    .find(Boolean);

  return {
    format: "spdx",
    specVersion: /SPDXVersion:\s*SPDX-([^\s]+)/.exec(raw)?.[1] ?? "2.3",
    components: packages.map(parsePackage),
    dependencies: collapseDependencies(relationships),
    rootRef: described ?? null,
  };
}

export function parseSpdx(raw: string, contentType?: string): ParsedSbom {
  const trimmed = raw.trimStart();
  if (contentType?.includes("json") || trimmed.startsWith("{")) {
    return parseSpdxJson(raw);
  }
  return parseSpdxTagValue(raw);
}

function collapseDependencies(deps: ParsedDependency[]): ParsedDependency[] {
  const byRef = new Map<string, Set<string>>();
  for (const dep of deps) {
    byRef.set(dep.ref, byRef.get(dep.ref) ?? new Set());
    for (const child of dep.dependsOn) byRef.get(dep.ref)?.add(child);
  }
  return [...byRef.entries()].map(([ref, children]) => ({ ref, dependsOn: [...children] }));
}
