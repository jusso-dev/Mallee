import { NextResponse } from "next/server";
import { desc, eq } from "drizzle-orm";
import { db } from "@/db";
import { projects, projectVersions } from "@/db/schema";
import { authenticateToken, requireScope } from "@/lib/api/tokens";

export async function GET(req: Request) {
  const ctx = await authenticateToken(req.headers.get("authorization"));
  if (!ctx) return NextResponse.json({ error: "unauthorised" }, { status: 401 });
  try {
    requireScope(ctx, "project:read");
  } catch (err) {
    return NextResponse.json({ error: (err as Error).message }, { status: 403 });
  }

  const rows = await db
    .select({
      id: projects.id,
      name: projects.name,
      classifier: projects.classifier,
      latestVersion: projectVersions.version,
      uploadedAt: projectVersions.uploadedAt,
      failingPolicy: projectVersions.failingPolicy,
    })
    .from(projects)
    .leftJoin(
      projectVersions,
      eq(projectVersions.projectId, projects.id) && eq(projectVersions.isLatest, true)
    )
    .where(eq(projects.organisationId, ctx.organisationId))
    .orderBy(desc(projectVersions.uploadedAt));

  return NextResponse.json({ projects: rows });
}
