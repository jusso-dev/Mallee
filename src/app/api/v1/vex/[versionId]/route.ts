import { NextResponse } from "next/server";
import { exportVexForVersion, vexToXml } from "@/lib/vex/exporter";
import { authenticateToken, requireScope } from "@/lib/api/tokens";

export async function GET(
  req: Request,
  { params }: { params: Promise<{ versionId: string }> }
) {
  const ctx = await authenticateToken(req.headers.get("authorization"));
  if (!ctx) return NextResponse.json({ error: "unauthorised" }, { status: 401 });
  try {
    requireScope(ctx, "finding:read");
  } catch (err) {
    return NextResponse.json({ error: (err as Error).message }, { status: 403 });
  }
  const { versionId } = await params;
  try {
    const url = new URL(req.url);
    const doc = await exportVexForVersion(ctx.organisationId, versionId, {
      externalSbomUrl: url.searchParams.get("externalSbomUrl") ?? undefined,
    });
    const accept = req.headers.get("accept") ?? "";
    if (accept.includes("application/xml") || accept.includes("text/xml")) {
      return new NextResponse(vexToXml(doc), {
        headers: { "content-type": "application/xml; charset=utf-8" },
      });
    }
    return NextResponse.json(doc);
  } catch (err) {
    return NextResponse.json({ error: (err as Error).message }, { status: 404 });
  }
}
