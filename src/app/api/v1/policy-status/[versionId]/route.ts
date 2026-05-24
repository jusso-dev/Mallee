import { NextResponse } from "next/server";
import { and, eq } from "drizzle-orm";
import { db } from "@/db";
import { policies, policyViolations, projectVersions, projects } from "@/db/schema";
import { authenticateToken, requireScope } from "@/lib/api/tokens";

export async function GET(
  req: Request,
  { params }: { params: Promise<{ versionId: string }> }
) {
  const ctx = await authenticateToken(req.headers.get("authorization"));
  if (!ctx) return NextResponse.json({ error: "unauthorised" }, { status: 401 });
  try {
    requireScope(ctx, "project:read");
  } catch (err) {
    return NextResponse.json({ error: (err as Error).message }, { status: 403 });
  }

  const { versionId } = await params;
  const [version] = await db
    .select({
      versionId: projectVersions.id,
      failingPolicy: projectVersions.failingPolicy,
    })
    .from(projectVersions)
    .innerJoin(projects, eq(projects.id, projectVersions.projectId))
    .where(
      and(
        eq(projectVersions.id, versionId),
        eq(projects.organisationId, ctx.organisationId)
      )
    );
  if (!version) return NextResponse.json({ error: "not found" }, { status: 404 });

  const violations = await db
    .select({
      id: policyViolations.id,
      detail: policyViolations.detail,
      type: policyViolations.violationType,
      policyName: policies.name,
      policyAction: policies.action,
    })
    .from(policyViolations)
    .innerJoin(policies, eq(policies.id, policyViolations.policyId))
    .where(eq(policyViolations.projectVersionId, versionId));

  return NextResponse.json({
    versionId: version.versionId,
    failingPolicy: version.failingPolicy,
    violations,
  });
}
