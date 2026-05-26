import { and, eq } from "drizzle-orm";
import { db } from "@/db";
import {
  components,
  componentOccurrences,
  projects,
  projectVersions,
} from "@/db/schema";
import { parseCycloneDx, computeDependencyPaths, type ParsedSbom } from "./cyclonedx-parser";
import { parseSpdx } from "./spdx-parser";

export type IngestInput = {
  organisationId: string;
  projectName: string;
  projectVersion: string;
  sbomBody: string;
  contentType?: string;
  filename?: string;
};

export type ParsedIngestInput = Omit<IngestInput, "sbomBody" | "contentType" | "filename"> & {
  sbom: ParsedSbom;
};

export type IngestResult = {
  projectId: string;
  projectVersionId: string;
  sbom: ParsedSbom;
  componentsCreated: number;
  componentsReused: number;
};

export async function ingestSbom(input: IngestInput): Promise<IngestResult> {
  const sbom = parseSbom(input.sbomBody, input.contentType, input.filename);
  return ingestParsedSbom({ ...input, sbom });
}

export async function ingestParsedSbom(input: ParsedIngestInput): Promise<IngestResult> {
  const sbom = input.sbom;
  // Find or create the project (deduplicated by org + name).
  let [project] = await db
    .select()
    .from(projects)
    .where(
      and(eq(projects.organisationId, input.organisationId), eq(projects.name, input.projectName))
    );
  if (!project) {
    const inserted = await db
      .insert(projects)
      .values({
        organisationId: input.organisationId,
        name: input.projectName,
        description: null,
      })
      .returning();
    project = inserted[0];
  }

  // New SBOM uploads always create a new version. They never overwrite
  // history. Re-mark which version is the latest.
  await db
    .update(projectVersions)
    .set({ isLatest: false })
    .where(eq(projectVersions.projectId, project.id));

  const [version] = await db
    .insert(projectVersions)
    .values({
      projectId: project.id,
      version: input.projectVersion,
      sbomFormat: sbom.format,
      sbomSpecVersion: sbom.specVersion,
      isLatest: true,
    })
    .onConflictDoUpdate({
      target: [projectVersions.projectId, projectVersions.version],
      set: {
        uploadedAt: new Date(),
        sbomSpecVersion: sbom.specVersion,
        isLatest: true,
      },
    })
    .returning();

  let componentsCreated = 0;
  let componentsReused = 0;

  const refToComponentId = new Map<string, string>();
  const pathInfo = computeDependencyPaths(sbom);

  for (const c of sbom.components) {
    // Components are deduplicated globally within an org by name + version + purl.
    let [row] = await db
      .select()
      .from(components)
      .where(
        and(
          eq(components.organisationId, input.organisationId),
          eq(components.name, c.name),
          eq(components.version, c.version),
          c.purl ? eq(components.purl, c.purl) : eq(components.purl, c.purl as unknown as string)
        )
      );

    if (!row) {
      try {
        const inserted = await db
          .insert(components)
          .values({
            organisationId: input.organisationId,
            name: c.name,
            version: c.version,
            purl: c.purl,
            cpe: c.cpe,
            ecosystem: c.ecosystem,
            licenseExpression: c.licenseExpression,
            licenseId: c.licenseId,
            hashes: c.hashes,
            description: c.description,
          })
          .returning();
        row = inserted[0];
        componentsCreated += 1;
      } catch (err) {
        // Race on the dedup index: fetch the existing row.
        const refetch = await db
          .select()
          .from(components)
          .where(
            and(
              eq(components.organisationId, input.organisationId),
              eq(components.name, c.name),
              eq(components.version, c.version)
            )
          );
        if (!refetch[0]) throw err;
        row = refetch[0];
        componentsReused += 1;
      }
    } else {
      componentsReused += 1;
    }

    if (c.bomRef) refToComponentId.set(c.bomRef, row.id);

    const path = c.bomRef ? pathInfo.get(c.bomRef) : undefined;

    await db
      .insert(componentOccurrences)
      .values({
        projectVersionId: version.id,
        componentId: row.id,
        scope: "required",
        dependencyPath: path?.path ?? [],
        isDirect: path?.isDirect ?? false,
      })
      .onConflictDoUpdate({
        target: [componentOccurrences.projectVersionId, componentOccurrences.componentId],
        set: {
          dependencyPath: path?.path ?? [],
          isDirect: path?.isDirect ?? false,
        },
      });
  }

  return {
    projectId: project.id,
    projectVersionId: version.id,
    sbom,
    componentsCreated,
    componentsReused,
  };
}

export function parseSbom(raw: string, contentType?: string, filename?: string): ParsedSbom {
  const lowerType = contentType?.toLowerCase() ?? "";
  const lowerName = filename?.toLowerCase() ?? "";
  const trimmed = raw.trimStart();
  const looksSpdxJson =
    trimmed.startsWith("{") &&
    (() => {
      try {
        const doc = JSON.parse(raw) as Record<string, unknown>;
        return typeof doc.spdxVersion === "string" || Array.isArray(doc.packages);
      } catch {
        return false;
      }
    })();
  if (
    lowerType.includes("spdx") ||
    lowerName.endsWith(".spdx") ||
    lowerName.endsWith(".spdx.json") ||
    lowerName.endsWith(".spdx.txt") ||
    looksSpdxJson ||
    /^SPDXVersion:\s*SPDX-2\.[23]/m.test(raw)
  ) {
    return parseSpdx(raw, contentType);
  }
  return parseCycloneDx(raw, contentType);
}
