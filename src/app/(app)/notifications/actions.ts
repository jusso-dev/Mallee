"use server";

import { db } from "@/db";
import { notificationRules } from "@/db/schema";
import { requireSession, requireRole } from "@/lib/auth-helpers";

export async function createRule(form: FormData) {
  const ctx = await requireSession();
  requireRole(ctx, ["admin", "maintainer"]);

  const name = String(form.get("name") ?? "");
  const trigger = String(form.get("trigger") ?? "");
  const channel = String(form.get("channel") ?? "");
  const target = String(form.get("target") ?? "");

  if (!name || !trigger || !channel || !target) throw new Error("All fields are required");

  await db.insert(notificationRules).values({
    organisationId: ctx.organisation.id,
    name,
    trigger: trigger as "new_finding",
    channel: channel as "email",
    target,
  });
}
