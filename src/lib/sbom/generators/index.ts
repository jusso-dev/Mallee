import { eq, sql } from "drizzle-orm";
import { db } from "@/db";
import { imageLayers, projects, watchedSources } from "@/db/schema";
import { decryptSecret } from "@/lib/crypto/secrets";
import { ingestParsedSbom } from "@/lib/sbom/ingest";
import { generateFromGit } from "./git";
import { generateFromOci } from "./oci";

export async function runWatchedSource(sourceId: string) {
  const [source] = await db.select().from(watchedSources).where(eq(watchedSources.id, sourceId));
  if (!source) throw new Error("watched source not found");
  const [project] = await db.select().from(projects).where(eq(projects.id, source.projectId));
  if (!project) throw new Error("project not found");
  try {
    const credentials = decryptSecret(source.credentialsEncrypted);
    const generated =
      source.kind === "git"
        ? await generateFromGit({ url: source.url, credentials })
        : await generateFromOci({ url: source.url, credentials });
    const result = await ingestParsedSbom({
      organisationId: project.organisationId,
      projectName: project.name,
      projectVersion: generated.projectVersion,
      sbom: generated.sbom,
    });
    for (const layer of generated.layers ?? []) {
      await db
        .insert(imageLayers)
        .values({
          projectVersionId: result.projectVersionId,
          imageRef: layer.imageRef,
          digest: layer.digest,
          mediaType: layer.mediaType,
          sizeBytes: layer.sizeBytes,
        })
        .onConflictDoUpdate({
          target: [imageLayers.digest],
          set: {
            reusedCount: sql`${imageLayers.reusedCount} + 1`,
          },
        });
    }
    await db
      .update(watchedSources)
      .set({ lastRunAt: new Date(), lastStatus: "success", lastError: null })
      .where(eq(watchedSources.id, source.id));
    return result;
  } catch (err) {
    await db
      .update(watchedSources)
      .set({
        lastRunAt: new Date(),
        lastStatus: "failed",
        lastError: (err as Error).message,
      })
      .where(eq(watchedSources.id, source.id));
    throw err;
  }
}
