import { NextResponse } from "next/server";
import { and, desc, eq } from "drizzle-orm";
import { db } from "@/db";
import { components, findings, vulnerabilities } from "@/db/schema";
import { authenticateToken, requireScope } from "@/lib/api/tokens";

export async function GET(req: Request) {
  const ctx = await authenticateToken(req.headers.get("authorization"));
  if (!ctx) return NextResponse.json({ error: "unauthorised" }, { status: 401 });
  try {
    requireScope(ctx, "finding:read");
  } catch (err) {
    return NextResponse.json({ error: (err as Error).message }, { status: 403 });
  }

  const url = new URL(req.url);
  const severity = url.searchParams.get("severity");

  let whereClause = and(
    eq(findings.organisationId, ctx.organisationId),
    eq(findings.state, "active")
  );
  if (severity) {
    whereClause = and(
      whereClause,
      eq(vulnerabilities.severity, severity as "low" | "medium" | "high" | "critical")
    );
  }

  const rows = await db
    .select({
      id: findings.id,
      matchedAt: findings.matchedAt,
      vulnerability: {
        source: vulnerabilities.source,
        sourceId: vulnerabilities.sourceId,
        severity: vulnerabilities.severity,
        cvssScore: vulnerabilities.cvssScore,
        title: vulnerabilities.title,
      },
      component: {
        name: components.name,
        version: components.version,
        purl: components.purl,
      },
    })
    .from(findings)
    .innerJoin(vulnerabilities, eq(vulnerabilities.id, findings.vulnerabilityId))
    .innerJoin(components, eq(components.id, findings.componentId))
    .where(whereClause)
    .orderBy(desc(findings.matchedAt))
    .limit(500);

  return NextResponse.json({ findings: rows });
}
