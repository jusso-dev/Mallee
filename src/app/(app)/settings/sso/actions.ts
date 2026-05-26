"use server";

import { revalidatePath } from "next/cache";
import { eq } from "drizzle-orm";
import { db } from "@/db";
import { organisations, samlProviders, ssoProviders } from "@/db/schema";
import { encryptSecret } from "@/lib/crypto/secrets";
import { parseSamlMetadata } from "@/lib/sso/saml";
import { requireRole, requireSession } from "@/lib/auth-helpers";

function role(value: FormDataEntryValue | null) {
  const next = String(value ?? "read_only");
  return next === "admin" || next === "maintainer" || next === "read_only" ? next : "read_only";
}

export async function createOidcProvider(form: FormData) {
  const ctx = await requireSession();
  requireRole(ctx, ["admin"]);
  await db.insert(ssoProviders).values({
    organisationId: ctx.organisation.id,
    name: String(form.get("name") ?? "OIDC"),
    discoveryUrl: String(form.get("discoveryUrl") ?? ""),
    clientId: String(form.get("clientId") ?? ""),
    clientSecretEncrypted: encryptSecret(String(form.get("clientSecret") ?? "")) ?? "",
    emailDomain: String(form.get("emailDomain") ?? "") || null,
    defaultRole: role(form.get("defaultRole")),
    groupRoleMap: parseGroupRoleMap(String(form.get("groupRoleMap") ?? "")),
  });
  revalidatePath("/settings/sso");
}

export async function createSamlProvider(form: FormData) {
  const ctx = await requireSession();
  requireRole(ctx, ["admin"]);
  const metadataXml = String(form.get("metadataXml") ?? "");
  const parsed = parseSamlMetadata(metadataXml);
  await db.insert(samlProviders).values({
    organisationId: ctx.organisation.id,
    name: String(form.get("name") ?? "SAML"),
    metadataXml,
    ssoUrl: parsed.ssoUrl,
    certificate: parsed.certificate,
    defaultRole: role(form.get("defaultRole")),
    groupRoleMap: parseGroupRoleMap(String(form.get("groupRoleMap") ?? "")),
  });
  revalidatePath("/settings/sso");
}

export async function updatePublicExplore(form: FormData) {
  const ctx = await requireSession();
  requireRole(ctx, ["admin"]);
  const enabled = form.get("publicExplore") === "on";
  const settings = { ...(ctx.organisation.settings as Record<string, unknown>), public_explore: enabled };
  await db.update(organisations).set({ settings }).where(eq(organisations.id, ctx.organisation.id));
  revalidatePath("/settings/sso");
}

function parseGroupRoleMap(raw: string): Record<string, string> {
  return Object.fromEntries(
    raw
      .split(/\r?\n|,/)
      .map((line) => line.trim())
      .filter(Boolean)
      .map((line) => line.split("=").map((part) => part.trim()))
      .filter(([group, mappedRole]) => group && mappedRole)
  );
}
