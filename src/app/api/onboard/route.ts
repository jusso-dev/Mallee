import { NextResponse } from "next/server";
import { eq } from "drizzle-orm";
import { db } from "@/db";
import { organisations, users } from "@/db/schema";
import { getSession } from "@/lib/auth-helpers";
import { slugify } from "@/lib/utils";

export async function POST(req: Request) {
  const session = await getSession();
  if (!session?.user) return NextResponse.json({ error: "unauthorised" }, { status: 401 });

  const body = (await req.json()) as { organisationName?: string };
  const name = (body.organisationName ?? "").trim() || `${session.user.name}'s workspace`;

  // If the user already has an org, no-op.
  const [existing] = await db.select().from(users).where(eq(users.id, session.user.id));
  if (existing?.organisationId) {
    return NextResponse.json({ organisationId: existing.organisationId });
  }

  // Generate a unique slug.
  let slug = slugify(name) || `org-${Date.now().toString(36)}`;
  for (let i = 0; i < 5; i += 1) {
    const clash = await db.select().from(organisations).where(eq(organisations.slug, slug));
    if (!clash.length) break;
    slug = `${slug}-${Math.floor(Math.random() * 1000)}`;
  }

  const [org] = await db.insert(organisations).values({ name, slug }).returning();

  await db
    .update(users)
    .set({ organisationId: org.id, role: "admin" })
    .where(eq(users.id, session.user.id));

  return NextResponse.json({ organisationId: org.id });
}
