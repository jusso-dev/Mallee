import { NextResponse } from "next/server";
import { consumeSamlResponse } from "@/lib/sso/saml";

export async function POST(
  req: Request,
  { params }: { params: Promise<{ providerId: string }> }
) {
  const { providerId } = await params;
  const contentType = req.headers.get("content-type") ?? "";
  const responseXml = contentType.includes("form")
    ? Buffer.from(String((await req.formData()).get("SAMLResponse") ?? ""), "base64").toString("utf8")
    : await req.text();
  try {
    const user = await consumeSamlResponse(providerId, responseXml);
    return NextResponse.json({ userId: user.id, organisationId: user.organisationId, role: user.role });
  } catch (err) {
    return NextResponse.json({ error: (err as Error).message }, { status: 403 });
  }
}
