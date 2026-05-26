import { createVerify } from "node:crypto";
import { eq } from "drizzle-orm";
import { db } from "@/db";
import { samlProviders, users, type User } from "@/db/schema";

export type ParsedSamlMetadata = {
  ssoUrl: string;
  certificate: string;
};

export function parseSamlMetadata(metadataXml: string): ParsedSamlMetadata {
  const ssoUrl =
    /SingleSignOnService[^>]+Location=["']([^"']+)["']/i.exec(metadataXml)?.[1] ??
    /<SingleSignOnService>([^<]+)<\/SingleSignOnService>/i.exec(metadataXml)?.[1];
  const certificate = /<X509Certificate>([\s\S]*?)<\/X509Certificate>/i
    .exec(metadataXml)?.[1]
    ?.replace(/\s+/g, "");
  if (!ssoUrl || !certificate) throw new Error("SAML metadata must include SSO URL and certificate");
  return { ssoUrl, certificate };
}

export function verifySamlSignature(xml: string, certificate: string): boolean {
  const signature = /<SignatureValue>([\s\S]*?)<\/SignatureValue>/i.exec(xml)?.[1]?.replace(/\s+/g, "");
  const signedInfo = /<SignedInfo>([\s\S]*?)<\/SignedInfo>/i.exec(xml)?.[0];
  if (!signature || !signedInfo) return false;
  try {
    const pem = `-----BEGIN CERTIFICATE-----\n${certificate.match(/.{1,64}/g)?.join("\n")}\n-----END CERTIFICATE-----`;
    const verifier = createVerify("RSA-SHA256");
    verifier.update(signedInfo);
    return verifier.verify(pem, signature, "base64");
  } catch {
    return false;
  }
}

function attr(xml: string, name: string): string | null {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(`<Attribute[^>]+Name=["']${escaped}["'][\\s\\S]*?<AttributeValue[^>]*>([\\s\\S]*?)<\\/AttributeValue>`, "i");
  return re.exec(xml)?.[1]?.trim() ?? null;
}

function mappedRole(groups: string[], defaultRole: User["role"], mapValue: unknown): User["role"] {
  const map = mapValue && typeof mapValue === "object" ? mapValue as Record<string, User["role"]> : {};
  for (const group of groups) {
    const role = map[group];
    if (role === "admin" || role === "maintainer" || role === "read_only") return role;
  }
  return defaultRole;
}

export async function consumeSamlResponse(providerId: string, responseXml: string): Promise<User> {
  const [provider] = await db
    .select()
    .from(samlProviders)
    .where(eq(samlProviders.id, providerId));
  if (!provider || !provider.isActive) throw new Error("SAML provider is not active");
  if (!verifySamlSignature(responseXml, provider.certificate)) {
    throw new Error("SAML response signature verification failed");
  }
  const email = attr(responseXml, "email") ?? attr(responseXml, "mail");
  if (!email) throw new Error("SAML response is missing email");
  const groups = (attr(responseXml, "groups") ?? "").split(/[,;]/).map((g) => g.trim()).filter(Boolean);
  const role = mappedRole(groups, provider.defaultRole, provider.groupRoleMap);
  const [existing] = await db.select().from(users).where(eq(users.email, email));
  if (existing) {
    const [updated] = await db
      .update(users)
      .set({ organisationId: provider.organisationId, role, updatedAt: new Date() })
      .where(eq(users.id, existing.id))
      .returning();
    return updated;
  }
  const [created] = await db
    .insert(users)
    .values({
      id: `saml:${provider.id}:${email}`,
      email,
      name: attr(responseXml, "name") ?? email,
      emailVerified: true,
      organisationId: provider.organisationId,
      role,
    })
    .returning();
  return created;
}
