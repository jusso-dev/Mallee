import type { NormalisedRange } from "@/lib/vuln-sources/interface";

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function fixedVersionFromRanges(ranges: NormalisedRange[] | unknown): string | null {
  if (!Array.isArray(ranges)) return null;
  for (const range of ranges) {
    if (!range || typeof range !== "object" || !("events" in range) || !Array.isArray(range.events)) {
      continue;
    }
    const events = range.events as Array<{ type?: string; version?: string }>;
    const fixed = events.find((event) => event.type === "fixed" && event.version);
    if (fixed?.version) return fixed.version;
  }
  return null;
}

export function ecosystemManifest(ecosystem: string | null): string | null {
  if (ecosystem === "npm") return "package.json";
  if (ecosystem === "pypi") return "pyproject.toml";
  if (ecosystem === "go") return "go.mod";
  if (ecosystem === "maven") return "pom.xml";
  return null;
}

export function bumpManifestText(
  manifest: string,
  ecosystem: string,
  name: string,
  fixedVersion: string
): string {
  if (ecosystem === "npm") {
    const json = JSON.parse(manifest) as Record<string, Record<string, string>>;
    for (const key of ["dependencies", "devDependencies", "optionalDependencies"]) {
      if (json[key]?.[name]) json[key][name] = `^${fixedVersion}`;
    }
    return `${JSON.stringify(json, null, 2)}\n`;
  }
  if (ecosystem === "pypi") {
    return manifest.replace(new RegExp(`(${escapeRegex(name)}\\s*[=~<>!]+)\\s*["']?[^"',\\n]+`, "i"), `$1${fixedVersion}`);
  }
  if (ecosystem === "go") {
    return manifest.replace(new RegExp(`(${escapeRegex(name)}\\s+)v?[^\\s]+`), `$1v${fixedVersion}`);
  }
  if (ecosystem === "maven") {
    return manifest.replace(new RegExp(`(<artifactId>${escapeRegex(name)}</artifactId>[\\s\\S]*?<version>)([^<]+)(</version>)`), `$1${fixedVersion}$3`);
  }
  return manifest;
}
