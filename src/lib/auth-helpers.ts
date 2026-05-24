import { headers } from "next/headers";
import { redirect } from "next/navigation";
import { eq } from "drizzle-orm";
import { auth } from "./auth";
import { db } from "@/db";
import { users, organisations, type Organisation, type User } from "@/db/schema";

export type SessionContext = {
  user: User;
  organisation: Organisation;
};

export async function getSession() {
  return auth.api.getSession({ headers: await headers() });
}

export async function getSessionContext(): Promise<SessionContext | null> {
  const session = await getSession();
  if (!session?.user) return null;

  const [user] = await db.select().from(users).where(eq(users.id, session.user.id));
  if (!user || !user.organisationId) return null;

  const [org] = await db
    .select()
    .from(organisations)
    .where(eq(organisations.id, user.organisationId));
  if (!org) return null;

  return { user, organisation: org };
}

export async function requireSession(): Promise<SessionContext> {
  const ctx = await getSessionContext();
  if (!ctx) redirect("/sign-in");
  return ctx;
}

export function requireRole(ctx: SessionContext, allowed: Array<User["role"]>) {
  if (!allowed.includes(ctx.user.role)) {
    throw new Error(`Forbidden: requires one of ${allowed.join(", ")}`);
  }
}
