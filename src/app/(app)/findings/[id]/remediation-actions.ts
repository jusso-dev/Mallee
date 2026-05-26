"use server";

import { revalidatePath } from "next/cache";
import { planRemediationForFinding } from "@/lib/remediation";
import { requireRole, requireSession } from "@/lib/auth-helpers";

export async function createRemediationPlan(findingId: string) {
  const ctx = await requireSession();
  requireRole(ctx, ["admin", "maintainer"]);
  await planRemediationForFinding(ctx.organisation.id, findingId);
  revalidatePath(`/findings/${findingId}`);
}
