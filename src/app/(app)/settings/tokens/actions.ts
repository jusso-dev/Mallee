"use server";

import { db } from "@/db";
import { apiTokens } from "@/db/schema";
import { requireSession, requireRole } from "@/lib/auth-helpers";
import { generateToken } from "@/lib/api/tokens";

export async function createToken(form: FormData): Promise<string> {
  const ctx = await requireSession();
  requireRole(ctx, ["admin"]);

  const name = String(form.get("name") ?? "").trim();
  if (!name) throw new Error("Name is required");
  const scopes = form.getAll("scopes").map((v) => String(v));
  if (!scopes.length) throw new Error("At least one scope is required");

  const { plain, hash } = generateToken();
  await db.insert(apiTokens).values({
    organisationId: ctx.organisation.id,
    name,
    tokenHash: hash,
    scopes,
    createdBy: ctx.user.id,
  });
  return plain;
}
