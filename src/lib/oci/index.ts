import { createHash } from "node:crypto";
import type { ParsedComponent, ParsedSbom } from "@/lib/sbom/cyclonedx-parser";

type OciManifest = {
  layers?: Array<{ mediaType?: string; digest: string; size?: number }>;
};

function registryUrl(imageRef: string): { registry: string; repo: string; tag: string } {
  const [repoPart, tag = "latest"] = imageRef.split(":");
  const parts = repoPart.split("/");
  const registry = parts[0]?.includes(".") ? parts.shift() ?? "registry-1.docker.io" : "registry-1.docker.io";
  const repo = registry === "registry-1.docker.io" && parts.length === 1 ? `library/${parts[0]}` : parts.join("/");
  return { registry, repo, tag };
}

export async function fetchOciManifest(imageRef: string, token?: string | null): Promise<OciManifest> {
  const { registry, repo, tag } = registryUrl(imageRef);
  const response = await fetch(`https://${registry}/v2/${repo}/manifests/${tag}`, {
    headers: {
      accept: "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json",
      ...(token ? { authorization: `Bearer ${token}` } : {}),
    },
  });
  if (!response.ok) throw new Error(`OCI manifest fetch failed: ${response.status}`);
  return response.json() as Promise<OciManifest>;
}

export function layersFromManifest(imageRef: string, manifest: OciManifest) {
  return (manifest.layers ?? []).map((layer) => ({
    imageRef,
    digest: layer.digest,
    mediaType: layer.mediaType ?? null,
    sizeBytes: layer.size ?? null,
  }));
}

function osComponent(name: string, version: string): ParsedComponent {
  return {
    name,
    version,
    purl: `pkg:deb/debian/${name}@${version}`,
    cpe: null,
    ecosystem: "debian",
    licenseExpression: null,
    licenseId: null,
    hashes: {},
    description: null,
    bomRef: `pkg:deb/debian/${name}@${version}`,
  };
}

export function generateOciSbomFromManifest(imageRef: string, manifest: OciManifest): ParsedSbom {
  const components = layersFromManifest(imageRef, manifest).map((layer, index) =>
    osComponent(`oci-layer-${index + 1}`, layer.digest.slice(7, 19))
  );
  return {
    format: "cyclonedx",
    specVersion: "1.5",
    components,
    dependencies: [],
    rootRef: null,
  };
}

const KNOWN_BINARIES = ["openssl", "glibc", "boringssl", "sqlite", "zlib"] as const;

export function fingerprintLayerBinaries(files: Array<{ path: string; content: Buffer | string }>) {
  return files
    .map((file) => {
      const lower = file.path.toLowerCase();
      const detected = KNOWN_BINARIES.find((name) => lower.includes(name));
      if (!detected) return null;
      const bytes = Buffer.isBuffer(file.content) ? file.content : Buffer.from(file.content);
      return {
        path: file.path,
        sha256: createHash("sha256").update(bytes).digest("hex"),
        detectedComponent: detected,
        detectedVersion: /(\d+\.\d+(?:\.\d+)?)/.exec(lower)?.[1] ?? null,
        evidence: { heuristic: "filename", matched: detected },
      };
    })
    .filter((item): item is NonNullable<typeof item> => Boolean(item));
}
