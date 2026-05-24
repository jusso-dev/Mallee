import { NextResponse } from "next/server";
import { exportVexForVersion } from "@/lib/vex/exporter";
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
    const doc = await exportVexForVersion(ctx.organisationId, versionId);
    return NextResponse.json(doc);
  } catch (err) {
    return NextResponse.json({ error: (err as Error).message }, { status: 404 });
  }
}
