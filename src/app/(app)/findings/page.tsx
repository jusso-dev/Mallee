import Link from "next/link";
import { and, desc, eq, gt, type SQL } from "drizzle-orm";
import { db } from "@/db";
import { components, findings, vulnerabilities } from "@/db/schema";
import { requireSession } from "@/lib/auth-helpers";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, THead, TBody, TR, TH, TD } from "@/components/ui/table";
import { SeverityBadge } from "@/components/severity-badge";
import { EpssBadge } from "@/components/epss-badge";
import { formatDateTime } from "@/lib/utils";

const SEVERITIES = ["critical", "high", "medium", "low"] as const;

export default async function FindingsPage({
  searchParams,
}: {
  searchParams: Promise<{ severity?: string; epss?: string; sort?: string }>;
}) {
  const ctx = await requireSession();
  const sp = await searchParams;
  const sev = sp.severity?.toLowerCase();
  const epss = sp.epss === "high";
  const sort = sp.sort === "epss" ? "epss" : "matched";

  let whereClause: SQL = and(
    eq(findings.organisationId, ctx.organisation.id),
    eq(findings.state, "active")
  ) as SQL;
  if (sev && (SEVERITIES as readonly string[]).includes(sev)) {
    whereClause = and(
      whereClause,
      eq(vulnerabilities.severity, sev as (typeof SEVERITIES)[number])
    ) as SQL;
  }
  if (epss) {
    whereClause = and(whereClause, gt(vulnerabilities.epssScore, 0.5)) as SQL;
  }

  const rows = await db
    .select({
      id: findings.id,
      matchedAt: findings.matchedAt,
      sourceId: vulnerabilities.sourceId,
      severity: vulnerabilities.severity,
      title: vulnerabilities.title,
      cvssScore: vulnerabilities.cvssScore,
      epssScore: vulnerabilities.epssScore,
      epssPercentile: vulnerabilities.epssPercentile,
      componentName: components.name,
      componentVersion: components.version,
    })
    .from(findings)
    .innerJoin(vulnerabilities, eq(vulnerabilities.id, findings.vulnerabilityId))
    .innerJoin(components, eq(components.id, findings.componentId))
    .where(whereClause)
    .orderBy(sort === "epss" ? desc(vulnerabilities.epssScore) : desc(findings.matchedAt))
    .limit(500);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Findings</h1>
        <p className="text-sm text-muted-foreground">
          Active matches across your component inventory.
        </p>
      </div>

      <div className="flex flex-wrap gap-2 text-sm">
        <Link
          href="/findings"
          className={!sev ? "rounded-md bg-muted px-2 py-1" : "rounded-md px-2 py-1"}
        >
          All
        </Link>
        {SEVERITIES.map((s) => (
          <Link
            key={s}
            href={`/findings?severity=${s}`}
            className={sev === s ? "rounded-md bg-muted px-2 py-1" : "rounded-md px-2 py-1"}
          >
            <SeverityBadge severity={s} />
          </Link>
        ))}
        <Link
          href={epss ? "/findings" : "/findings?epss=high&sort=epss"}
          className={epss ? "rounded-md bg-muted px-2 py-1" : "rounded-md px-2 py-1"}
        >
          EPSS &gt; 50%
        </Link>
        <Link
          href={sort === "epss" ? "/findings" : "/findings?sort=epss"}
          className={sort === "epss" ? "rounded-md bg-muted px-2 py-1" : "rounded-md px-2 py-1"}
        >
          Sort by EPSS
        </Link>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Results ({rows.length})</CardTitle>
        </CardHeader>
        <CardContent className="p-0">
          <Table>
            <THead>
              <TR>
                <TH>Severity</TH>
                <TH>Vulnerability</TH>
                <TH>CVSS</TH>
                <TH>EPSS</TH>
                <TH>Component</TH>
                <TH>Matched</TH>
              </TR>
            </THead>
            <TBody>
              {rows.map((f) => (
                <TR key={f.id}>
                  <TD><SeverityBadge severity={f.severity} /></TD>
                  <TD>
                    <Link href={`/findings/${f.id}`} className="hover:underline">
                      {f.sourceId}
                    </Link>
                    <div className="text-xs text-muted-foreground">{f.title}</div>
                  </TD>
                  <TD>{f.cvssScore?.toFixed(1) ?? "—"}</TD>
                  <TD><EpssBadge score={f.epssScore} percentile={f.epssPercentile} /></TD>
                  <TD className="text-muted-foreground">
                    {f.componentName}@{f.componentVersion}
                  </TD>
                  <TD className="text-muted-foreground">{formatDateTime(f.matchedAt)}</TD>
                </TR>
              ))}
            </TBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}
