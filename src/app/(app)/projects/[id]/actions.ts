"use server";

import { revalidatePath } from "next/cache";
import { and, eq } from "drizzle-orm";
import { db } from "@/db";
import { projectRepositories, projects, watchedSources } from "@/db/schema";
import { encryptSecret } from "@/lib/crypto/secrets";
import { requireRole, requireSession } from "@/lib/auth-helpers";
import { inngest } from "@/inngest/client";

async function requireProject(id: string) {
  const ctx = await requireSession();
  requireRole(ctx, ["admin", "maintainer"]);
  const [project] = await db
    .select()
    .from(projects)
    .where(and(eq(projects.id, id), eq(projects.organisationId, ctx.organisation.id)));
  if (!project) throw new Error("Project not found");
  return { ctx, project };
}

export async function addWatchedSource(projectId: string, form: FormData) {
  await requireProject(projectId);
  const kind = String(form.get("kind") ?? "git") as "git" | "oci";
  const url = String(form.get("url") ?? "");
  const credentials = String(form.get("credentials") ?? "");
  const refreshIntervalMinutes = Number(form.get("refreshIntervalMinutes") ?? 1440);
  if (!url) throw new Error("URL is required");
  const [source] = await db
    .insert(watchedSources)
    .values({
      projectId,
      kind,
      url,
      credentialsEncrypted: encryptSecret(credentials),
      refreshIntervalMinutes: Number.isFinite(refreshIntervalMinutes)
        ? refreshIntervalMinutes
        : 1440,
    })
    .returning();
  await inngest.send({ name: "mallee/watched-source.refresh.requested", data: { sourceId: source.id } });
  revalidatePath(`/projects/${projectId}`);
}

export async function addProjectRepository(projectId: string, form: FormData) {
  await requireProject(projectId);
  const owner = String(form.get("owner") ?? "");
  const repo = String(form.get("repo") ?? "");
  if (!owner || !repo) throw new Error("Owner and repo are required");
  await db.insert(projectRepositories).values({
    projectId,
    owner,
    repo,
    defaultBranch: String(form.get("defaultBranch") ?? "main"),
    ecosystem: String(form.get("ecosystem") ?? "") || null,
    manifestPath: String(form.get("manifestPath") ?? "") || null,
  });
  revalidatePath(`/projects/${projectId}`);
}
