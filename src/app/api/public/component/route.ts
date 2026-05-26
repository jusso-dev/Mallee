import { NextResponse } from "next/server";
import { publicComponentDetail } from "@/lib/public-explore";
import { checkRateLimit } from "@/lib/rate-limit";

export async function GET(req: Request) {
  const ip =
    req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ??
    req.headers.get("x-real-ip") ??
    "unknown";
  const limit = checkRateLimit(`public-component:${ip}`);
  if (!limit.ok) {
    return NextResponse.json(
      { error: "rate limit exceeded" },
      { status: 429, headers: { "retry-after": String(limit.retryAfter) } }
    );
  }
  const url = new URL(req.url);
  const query = url.searchParams.get("q") ?? url.searchParams.get("purl") ?? "";
  const result = await publicComponentDetail(query);
  if (!result) return NextResponse.json({ error: "not found" }, { status: 404 });
  return NextResponse.json(result);
}
