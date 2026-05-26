import { fetchOciManifest, generateOciSbomFromManifest, layersFromManifest } from "@/lib/oci";
import type { GeneratedSbom, GeneratorInput } from "./types";

export async function generateFromOci(input: GeneratorInput): Promise<GeneratedSbom> {
  const manifest = await fetchOciManifest(input.url, input.credentials);
  return {
    projectName: input.url,
    projectVersion: new Date().toISOString(),
    sbom: generateOciSbomFromManifest(input.url, manifest),
    layers: layersFromManifest(input.url, manifest),
  };
}
