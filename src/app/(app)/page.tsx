import Link from "next/link";
import { and, count, desc, eq, sql } from "drizzle-orm";
import { db } from "@/db";
import {
  components,
  componentOccurrences,
  findings,
  projectVersions,
  projects,
  vulnerabilities,
} from "@/db/schema";
import { requireSession } from "@/lib/auth-helpers";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { SeverityBadge } from "@/components/severity-badge";
import { formatDateTime } from "@/lib/utils";

export default async function DashboardPage() {
  const ctx = await requireSession();
  const orgId = ctx.organisation.id;

  const [{ value: totalComponents }] = await db
    .select({ value: sql<number>`count(*)::int` })
    .from(components)
    .where(eq(components.organisationId, orgId));

  const severityCounts = await db
    .select({
      severity: vulnerabilities.severity,
      value: sql<number>`count(*)::int`,
    })
    .from(findings)
    .innerJoin(vulnerabilities, eq(vulnerabilities.id, findings.vulnerabilityId))
    .where(and(eq(findings.organisationId, orgId), eq(findings.state, "active")))
    .groupBy(vulnerabilities.severity);

  const findingsBySeverity = Object.fromEntries(
    severityCounts.map((r) => [r.severity, r.value])
  ) as Record<string, number>;

  const [{ value: failingCount }] = await db
    .select({ value: sql<number>`count(*)::int` })
    .from(projectVersions)
    .innerJoin(projects, eq(projects.id, projectVersions.projectId))
    .where(and(eq(projects.organisationId, orgId), eq(projectVersions.failingPolicy, true)));

  const recentProjects = await db
    .select({
      id: projects.id,
      name: projects.name,
      latestVersion: projectVersions.version,
      uploadedAt: projectVersions.uploadedAt,
      failingPolicy: projectVersions.failingPolicy,
    })
    .from(projects)
    .leftJoin(
      projectVersions,
      and(eq(projectVersions.projectId, projects.id), eq(projectVersions.isLatest, true))
    )
    .where(eq(projects.organisationId, orgId))
    .orderBy(desc(projectVersions.uploadedAt))
    .limit(10);

  const widelyUsed = await db
    .select({
      id: components.id,
      name: components.name,
      version: components.version,
      uses: count(componentOccurrences.id),
    })
    .from(components)
    .innerJoin(componentOccurrences, eq(componentOccurrences.componentId, components.id))
    .where(eq(components.organisationId, orgId))
    .groupBy(components.id, components.name, components.version)
    .orderBy(desc(count(componentOccurrences.id)))
    .limit(8);

  const topEpss = await db
    .select({
      id: findings.id,
      sourceId: vulnerabilities.sourceId,
      score: vulnerabilities.epssScore,
      percentile: vulnerabilities.epssPercentile,
      componentName: components.name,
      componentVersion: components.version,
    })
    .from(findings)
    .innerJoin(vulnerabilities, eq(vulnerabilities.id, findings.vulnerabilityId))
    .innerJoin(components, eq(components.id, findings.componentId))
    .where(and(eq(findings.organisationId, orgId), eq(findings.state, "active")))
    .orderBy(desc(vulnerabilities.epssScore))
    .limit(10);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Portfolio</h1>
        <p className="text-sm text-muted-foreground">
          Know what you ship, and what just broke.
        </p>
      </div>

      <div className="grid grid-cols-2 gap-3 md:grid-cols-6">
        <StatCard label="Components" value={totalComponents} />
        <StatCard label="Critical" value={findingsBySeverity.critical ?? 0} severity="critical" />
        <StatCard label="High" value={findingsBySeverity.high ?? 0} severity="high" />
        <StatCard label="Medium" value={findingsBySeverity.medium ?? 0} severity="medium" />
        <StatCard label="Low" value={findingsBySeverity.low ?? 0} severity="low" />
        <StatCard label="Failing policy" value={failingCount} />
      </div>

      <div className="grid gap-6 md:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Recent projects</CardTitle>
          </CardHeader>
          <CardContent>
            {recentProjects.length === 0 ? (
              <p className="text-sm text-muted-foreground">
                No projects yet. Upload your first SBOM to get started.
              </p>
            ) : (
              <ul className="space-y-2 text-sm">
                {recentProjects.map((p) => (
                  <li key={p.id} className="flex items-center justify-between">
                    <Link href={`/projects/${p.id}`} className="hover:underline">
                      {p.name}
                    </Link>
                    <span className="text-muted-foreground">
                      {p.latestVersion ?? "—"} · {formatDateTime(p.uploadedAt)}
                      {p.failingPolicy ? (
                        <SeverityBadge severity="critical" className="ml-2" />
                      ) : null}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Most widely used components</CardTitle>
          </CardHeader>
          <CardContent>
            {widelyUsed.length === 0 ? (
              <p className="text-sm text-muted-foreground">No components yet.</p>
            ) : (
              <ul className="space-y-2 text-sm">
                {widelyUsed.map((c) => (
                  <li key={c.id} className="flex items-center justify-between">
                    <Link href={`/components/${c.id}`} className="hover:underline">
                      {c.name}@{c.version}
                    </Link>
                    <span className="text-muted-foreground">{c.uses} uses</span>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Highest EPSS findings</CardTitle>
        </CardHeader>
        <CardContent>
          {topEpss.filter((f) => f.score != null).length === 0 ? (
            <p className="text-sm text-muted-foreground">No EPSS scores yet.</p>
          ) : (
            <ul className="space-y-2 text-sm">
              {topEpss
                .filter((f) => f.score != null)
                .map((f) => (
                  <li key={f.id} className="flex items-center justify-between gap-4">
                    <div>
                      <Link href={`/findings/${f.id}`} className="hover:underline">
                        {f.sourceId}
                      </Link>
                      <div className="text-xs text-muted-foreground">
                        {f.componentName}@{f.componentVersion}
                      </div>
                    </div>
                    <span className="tabular-nums text-muted-foreground">
                      {((f.score ?? 0) * 100).toFixed(1)}%
                    </span>
                  </li>
                ))}
            </ul>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

function StatCard({
  label,
  value,
  severity,
}: {
  label: string;
  value: number;
  severity?: string;
}) {
  return (
    <Card>
      <CardHeader className="pb-1">
        <CardTitle>{label}</CardTitle>
      </CardHeader>
      <CardContent>
        <div className="flex items-baseline gap-2">
          <span className="text-2xl font-semibold tabular-nums">{value}</span>
          {severity ? <SeverityBadge severity={severity} /> : null}
        </div>
      </CardContent>
    </Card>
  );
}
