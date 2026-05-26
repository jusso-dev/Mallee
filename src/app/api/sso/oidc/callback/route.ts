import { NextResponse } from "next/server";
import { provisionOidcUser } from "@/lib/sso/jit";

export async function POST(req: Request) {
  const body = (await req.json()) as {
    providerId?: string;
    subject?: string;
    email?: string;
    name?: string;
    groups?: string[];
  };
  if (!body.providerId || !body.subject || !body.email) {
    return NextResponse.json({ error: "providerId, subject and email are required" }, { status: 400 });
  }
  try {
    const user = await provisionOidcUser({
      providerId: body.providerId,
      subject: body.subject,
      email: body.email,
      name: body.name,
      groups: body.groups,
    });
    return NextResponse.json({ userId: user.id, organisationId: user.organisationId, role: user.role });
  } catch (err) {
    return NextResponse.json({ error: (err as Error).message }, { status: 403 });
  }
}
