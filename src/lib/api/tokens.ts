import { createHash, randomBytes } from "node:crypto";
import { and, eq } from "drizzle-orm";
import { db } from "@/db";
import { apiTokens } from "@/db/schema";

const TOKEN_PREFIX = "mtk_";

export function generateToken(): { plain: string; hash: string } {
  const random = randomBytes(32).toString("base64url");
  const plain = `${TOKEN_PREFIX}${random}`;
  return { plain, hash: hashToken(plain) };
}

export function hashToken(plain: string): string {
  return createHash("sha256").update(plain).digest("hex");
}

export type TokenContext = {
  tokenId: string;
  organisationId: string;
  scopes: string[];
};

export async function authenticateToken(token: string | null | undefined): Promise<TokenContext | null> {
  if (!token) return null;
  const clean = token.replace(/^Bearer\s+/i, "").trim();
  if (!clean.startsWith(TOKEN_PREFIX)) return null;
  const hash = hashToken(clean);
  const [row] = await db.select().from(apiTokens).where(eq(apiTokens.tokenHash, hash));
  if (!row) return null;
  if (row.expiresAt && row.expiresAt < new Date()) return null;
  await db.update(apiTokens).set({ lastUsedAt: new Date() }).where(eq(apiTokens.id, row.id));
  return {
    tokenId: row.id,
    organisationId: row.organisationId,
    scopes: (row.scopes as string[]) ?? [],
  };
}

export function requireScope(ctx: TokenContext, scope: string): void {
  if (ctx.scopes.includes("*") || ctx.scopes.includes(scope)) return;
  throw new Error(`token missing required scope: ${scope}`);
}

export async function listTokensForOrg(organisationId: string) {
  return db
    .select({
      id: apiTokens.id,
      name: apiTokens.name,
      scopes: apiTokens.scopes,
      lastUsedAt: apiTokens.lastUsedAt,
      createdAt: apiTokens.createdAt,
      expiresAt: apiTokens.expiresAt,
    })
    .from(apiTokens)
    .where(eq(apiTokens.organisationId, organisationId));
}

export async function revokeToken(organisationId: string, tokenId: string) {
  await db
    .delete(apiTokens)
    .where(and(eq(apiTokens.id, tokenId), eq(apiTokens.organisationId, organisationId)));
}
