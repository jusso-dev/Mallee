import { NextResponse } from "next/server";
import { authenticateToken, requireScope } from "@/lib/api/tokens";
import { ingestSbom } from "@/lib/sbom/ingest";
import { inngest } from "@/inngest/client";

export const runtime = "nodejs";
export const maxDuration = 60;

/**
 * POST /api/v1/bom
 *
 * Accepts a CycloneDX SBOM. This is the call a CI pipeline makes after
 * generating an SBOM with a tool like Syft.
 *
 * Auth: Authorization: Bearer mtk_...
 *
 * Body forms accepted:
 *   multipart/form-data with "bom" file plus "projectName" and
 *     "projectVersion" fields.
 *   application/json envelope: { projectName, projectVersion, sbom }
 *   raw SBOM body with projectName + projectVersion as query string.
 */
export async function POST(req: Request) {
  const ctx = await authenticateToken(req.headers.get("authorization"));
  if (!ctx) return NextResponse.json({ error: "unauthorised" }, { status: 401 });

  try {
    requireScope(ctx, "bom:write");
  } catch (err) {
    return NextResponse.json({ error: (err as Error).message }, { status: 403 });
  }

  const url = new URL(req.url);
  const contentType = req.headers.get("content-type") ?? "";

  let projectName = url.searchParams.get("projectName") ?? "";
  let projectVersion = url.searchParams.get("projectVersion") ?? "";
  let sbomBody = "";
  let filename: string | undefined;

  if (contentType.includes("multipart/form-data")) {
    const form = await req.formData();
    projectName ||= String(form.get("projectName") ?? "");
    projectVersion ||= String(form.get("projectVersion") ?? "");
    const file = form.get("bom");
    if (!(file instanceof File)) {
      return NextResponse.json({ error: "bom file missing" }, { status: 400 });
    }
    filename = file.name;
    sbomBody = await file.text();
  } else if (contentType.includes("application/json")) {
    const body = (await req.json()) as {
      projectName?: string;
      projectVersion?: string;
      sbom?: unknown;
    };
    projectName ||= body.projectName ?? "";
    projectVersion ||= body.projectVersion ?? "";
    sbomBody =
      typeof body.sbom === "string" ? body.sbom : JSON.stringify(body.sbom ?? {});
  } else {
    sbomBody = await req.text();
  }

  if (!projectName || !projectVersion) {
    return NextResponse.json(
      { error: "projectName and projectVersion are required" },
      { status: 400 }
    );
  }
  if (!sbomBody) {
    return NextResponse.json({ error: "empty SBOM body" }, { status: 400 });
  }

  const result = await ingestSbom({
    organisationId: ctx.organisationId,
    projectName,
    projectVersion,
    sbomBody,
    contentType,
    filename,
  });

  // Queue analysis and policy evaluation. The HTTP response returns the moment
  // the SBOM has been persisted; the worker handles the rest.
  try {
    await inngest.send({
      name: "mallee/sbom.uploaded",
      data: {
        organisationId: ctx.organisationId,
        projectVersionId: result.projectVersionId,
        projectId: result.projectId,
      },
    });
  } catch (err) {
    // In dev without an Inngest dev server, run inline so the upload still
    // produces findings. The error is logged but does not fail the request.
    console.warn("[bom] inngest.send failed, running inline:", err);
    const { analyseProjectVersion } = await import("@/lib/analysis/matcher");
    const { evaluatePoliciesForVersion } = await import("@/lib/policy/evaluator");
    await analyseProjectVersion(ctx.organisationId, result.projectVersionId);
    await evaluatePoliciesForVersion(ctx.organisationId, result.projectVersionId);
  }

  return NextResponse.json({
    projectId: result.projectId,
    projectVersionId: result.projectVersionId,
    componentsCreated: result.componentsCreated,
    componentsReused: result.componentsReused,
  });
}
