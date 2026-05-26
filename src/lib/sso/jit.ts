import { eq } from "drizzle-orm";
import { db } from "@/db";
import { organisations, ssoProviders, users, type User } from "@/db/schema";

type JitInput = {
  providerId: string;
  subject: string;
  email: string;
  name?: string | null;
  groups?: string[];
};

function roleFromGroups(
  groups: string[],
  defaultRole: User["role"],
  groupRoleMap: unknown
): User["role"] {
  const map = groupRoleMap && typeof groupRoleMap === "object" ? groupRoleMap as Record<string, User["role"]> : {};
  for (const group of groups) {
    const role = map[group];
    if (role === "admin" || role === "maintainer" || role === "read_only") return role;
  }
  return defaultRole;
}

export async function provisionOidcUser(input: JitInput): Promise<User> {
  const [provider] = await db
    .select()
    .from(ssoProviders)
    .where(eq(ssoProviders.id, input.providerId));
  if (!provider || !provider.isActive) throw new Error("OIDC provider is not active");
  const domain = input.email.split("@")[1]?.toLowerCase();
  if (provider.emailDomain && domain !== provider.emailDomain.toLowerCase()) {
    throw new Error("Email domain is not allowed for this provider");
  }
  const [org] = await db
    .select()
    .from(organisations)
    .where(eq(organisations.id, provider.organisationId));
  if (!org) throw new Error("Organisation not found");

  const [existing] = await db.select().from(users).where(eq(users.email, input.email));
  const role = roleFromGroups(input.groups ?? [], provider.defaultRole, provider.groupRoleMap);
  if (existing) {
    const [updated] = await db
      .update(users)
      .set({ organisationId: org.id, role, updatedAt: new Date() })
      .where(eq(users.id, existing.id))
      .returning();
    return updated;
  }
  const [created] = await db
    .insert(users)
    .values({
      id: `oidc:${provider.id}:${input.subject}`,
      email: input.email,
      name: input.name ?? input.email,
      emailVerified: true,
      organisationId: org.id,
      role,
    })
    .returning();
  return created;
}
