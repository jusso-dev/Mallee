import { eq } from "drizzle-orm";
import { NextResponse } from "next/server";
import { db } from "@/db";
import { samlProviders } from "@/db/schema";

export async function GET(
  _req: Request,
  { params }: { params: Promise<{ providerId: string }> }
) {
  const { providerId } = await params;
  const [provider] = await db
    .select()
    .from(samlProviders)
    .where(eq(samlProviders.id, providerId));
  if (!provider || !provider.isActive) {
    return NextResponse.json({ error: "SAML provider not found" }, { status: 404 });
  }
  return NextResponse.redirect(provider.ssoUrl);
}
