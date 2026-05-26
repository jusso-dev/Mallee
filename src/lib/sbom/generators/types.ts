import type { ParsedSbom } from "../cyclonedx-parser";

export type GeneratorInput = {
  url: string;
  credentials?: string | null;
};

export type GeneratedSbom = {
  projectName: string;
  projectVersion: string;
  sbom: ParsedSbom;
  layers?: Array<{
    imageRef: string;
    digest: string;
    mediaType: string | null;
    sizeBytes: number | null;
  }>;
};
