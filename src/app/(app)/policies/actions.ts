"use server";

import { db } from "@/db";
import { policies } from "@/db/schema";
import { requireSession, requireRole } from "@/lib/auth-helpers";

function splitList(value: string | null): string[] {
  if (!value) return [];
  return value
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

export async function createPolicy(form: FormData) {
  const ctx = await requireSession();
  requireRole(ctx, ["admin", "maintainer"]);

  const name = String(form.get("name") ?? "");
  if (!name) throw new Error("Name is required");

  const conditions: Record<string, unknown> = {};
  const maxSeverity = String(form.get("maxSeverity") ?? "");
  if (maxSeverity) conditions.maxSeverity = maxSeverity;
  const maxAgeDays = form.get("maxAgeDays");
  if (maxAgeDays) conditions.maxVulnAgeDays = Number(maxAgeDays);
  const epssThreshold = form.get("epssThreshold");
  if (epssThreshold !== null && epssThreshold !== "") {
    conditions.epssThreshold = Number(epssThreshold);
  }
  if (form.get("requireReachable") === "on") {
    conditions.requireReachable = true;
  }
  const disallowed = splitList(String(form.get("disallowedLicenses") ?? ""));
  if (disallowed.length) conditions.disallowedLicenses = disallowed;
  const allowed = splitList(String(form.get("allowedLicensesOnly") ?? ""));
  if (allowed.length) conditions.allowedLicensesOnly = allowed;

  const action = String(form.get("action") ?? "warn") as "inform" | "warn" | "fail";

  await db.insert(policies).values({
    organisationId: ctx.organisation.id,
    name,
    conditions,
    action,
  });
}
