"use server";

import { and, eq } from "drizzle-orm";
import { db } from "@/db";
import { findingAnalysis, findings } from "@/db/schema";
import { requireSession, requireRole } from "@/lib/auth-helpers";

export async function saveAnalysis(findingId: string, form: FormData) {
  const ctx = await requireSession();
  requireRole(ctx, ["admin", "maintainer"]);

  // Ensure the finding belongs to the caller's org.
  const [finding] = await db
    .select()
    .from(findings)
    .where(and(eq(findings.id, findingId), eq(findings.organisationId, ctx.organisation.id)));
  if (!finding) throw new Error("finding not found");

  const state = String(form.get("state") ?? "in_triage");
  const justification = form.get("justification") ? String(form.get("justification")) : null;
  const response = form.get("response") ? String(form.get("response")) : null;
  const detail = form.get("detail") ? String(form.get("detail")) : null;

  await db.insert(findingAnalysis).values({
    findingId,
    state: state as "exploitable",
    justification: justification as "code_not_present" | null,
    response: response as "update" | null,
    detail,
    analystId: ctx.user.id,
  });
}
