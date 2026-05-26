import { NextResponse } from "next/server";
import { requireSession } from "@/lib/auth-helpers";
import { ingestSbom } from "@/lib/sbom/ingest";
import { inngest } from "@/inngest/client";

export const runtime = "nodejs";
export const maxDuration = 60;

/**
 * Browser-facing upload endpoint, separate from the API token endpoint at
 * /api/v1/bom. This one authenticates via the logged-in session so analysts
 * can drag-and-drop SBOMs from the UI.
 */
export async function POST(req: Request) {
  const ctx = await requireSession();
  const form = await req.formData();
  const projectName = String(form.get("projectName") ?? "");
  const projectVersion = String(form.get("projectVersion") ?? "");
  const file = form.get("bom");
  if (!projectName || !projectVersion) {
    return NextResponse.json(
      { error: "projectName and projectVersion are required" },
      { status: 400 }
    );
  }
  if (!(file instanceof File)) {
    return NextResponse.json({ error: "bom file missing" }, { status: 400 });
  }

  const sbomBody = await file.text();
  const result = await ingestSbom({
    organisationId: ctx.organisation.id,
    projectName,
    projectVersion,
    sbomBody,
    contentType: file.type,
    filename: file.name,
  });

  try {
    await inngest.send({
      name: "mallee/sbom.uploaded",
      data: {
        organisationId: ctx.organisation.id,
        projectVersionId: result.projectVersionId,
        projectId: result.projectId,
      },
    });
  } catch (err) {
    console.warn("[upload] inngest.send failed, running inline:", err);
    const { analyseProjectVersion } = await import("@/lib/analysis/matcher");
    const { evaluatePoliciesForVersion } = await import("@/lib/policy/evaluator");
    await analyseProjectVersion(ctx.organisation.id, result.projectVersionId);
    await evaluatePoliciesForVersion(ctx.organisation.id, result.projectVersionId);
  }

  return NextResponse.json({
    projectId: result.projectId,
    projectVersionId: result.projectVersionId,
    componentsCreated: result.componentsCreated,
    componentsReused: result.componentsReused,
  });
}
