import Link from "next/link";
import { and, desc, eq } from "drizzle-orm";
import { notFound } from "next/navigation";
import { db } from "@/db";
import {
  componentOccurrences,
  components,
  findingAnalysis,
  findingReachability,
  findingRemediationPrs,
  findings,
  projectVersions,
  projects,
  vulnerabilities,
} from "@/db/schema";
import { requireSession } from "@/lib/auth-helpers";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { SeverityBadge } from "@/components/severity-badge";
import { EpssBadge } from "@/components/epss-badge";
import { ReachabilityBadge } from "@/lib/reachability/badge";
import { Table, THead, TBody, TR, TH, TD } from "@/components/ui/table";
import { formatDateTime } from "@/lib/utils";
import { AnalysisForm } from "./analysis-form";
import { createRemediationPlan } from "./remediation-actions";

export default async function FindingDetail({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  const ctx = await requireSession();

  const [row] = await db
    .select({
      findingId: findings.id,
      state: findings.state,
      matchedAt: findings.matchedAt,
      vulnerabilityId: vulnerabilities.id,
      sourceId: vulnerabilities.sourceId,
      source: vulnerabilities.source,
      title: vulnerabilities.title,
      description: vulnerabilities.description,
      cvssScore: vulnerabilities.cvssScore,
      cvssVector: vulnerabilities.cvssVector,
      epssScore: vulnerabilities.epssScore,
      epssPercentile: vulnerabilities.epssPercentile,
      severity: vulnerabilities.severity,
      references: vulnerabilities.references,
      publishedAt: vulnerabilities.publishedAt,
      componentId: components.id,
      componentName: components.name,
      componentVersion: components.version,
      componentPurl: components.purl,
    })
    .from(findings)
    .innerJoin(vulnerabilities, eq(vulnerabilities.id, findings.vulnerabilityId))
    .innerJoin(components, eq(components.id, findings.componentId))
    .where(and(eq(findings.id, id), eq(findings.organisationId, ctx.organisation.id)));
  if (!row) notFound();

  const exposedVersions = await db
    .select({
      projectId: projects.id,
      projectName: projects.name,
      versionId: projectVersions.id,
      versionLabel: projectVersions.version,
    })
    .from(componentOccurrences)
    .innerJoin(projectVersions, eq(projectVersions.id, componentOccurrences.projectVersionId))
    .innerJoin(projects, eq(projects.id, projectVersions.projectId))
    .where(eq(componentOccurrences.componentId, row.componentId));

  const history = await db
    .select()
    .from(findingAnalysis)
    .where(eq(findingAnalysis.findingId, id))
    .orderBy(desc(findingAnalysis.updatedAt));

  const reachability = await db
    .select()
    .from(findingReachability)
    .where(eq(findingReachability.findingId, id))
    .orderBy(desc(findingReachability.updatedAt));

  const remediation = await db
    .select()
    .from(findingRemediationPrs)
    .where(eq(findingRemediationPrs.findingId, id))
    .orderBy(desc(findingRemediationPrs.updatedAt));

  return (
    <div className="space-y-6">
      <div>
        <Link href="/findings" className="text-xs text-muted-foreground hover:underline">
          ← Findings
        </Link>
        <h1 className="flex items-center gap-3 text-2xl font-semibold tracking-tight">
          {row.sourceId}
          <SeverityBadge severity={row.severity} />
        </h1>
        <p className="text-sm text-muted-foreground">{row.title}</p>
      </div>

      <div className="grid gap-6 md:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Vulnerability</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 text-sm">
            <div>
              <span className="text-muted-foreground">Source:</span> {row.source.toUpperCase()}
            </div>
            <div>
              <span className="text-muted-foreground">CVSS:</span>{" "}
              {row.cvssScore?.toFixed(1) ?? "—"}{" "}
              <span className="font-mono text-xs text-muted-foreground">{row.cvssVector ?? ""}</span>
            </div>
            <div className="flex items-center gap-2">
              <span className="text-muted-foreground">EPSS:</span>
              <EpssBadge score={row.epssScore} percentile={row.epssPercentile} />
            </div>
            <div className="flex items-center gap-2">
              <span className="text-muted-foreground">Reachability:</span>
              <ReachabilityBadge reachable={reachability[0]?.reachable} />
            </div>
            <div>
              <span className="text-muted-foreground">Published:</span>{" "}
              {formatDateTime(row.publishedAt)}
            </div>
            <div className="whitespace-pre-wrap text-muted-foreground">{row.description}</div>
            <div>
              <p className="mb-1 text-xs uppercase tracking-wide text-muted-foreground">References</p>
              <ul className="space-y-1">
                {(row.references as string[]).map((ref) => (
                  <li key={ref}>
                    <a href={ref} className="text-eucalypt-300 hover:underline" target="_blank" rel="noreferrer">
                      {ref}
                    </a>
                  </li>
                ))}
              </ul>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Affected component</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="text-sm">
              <Link href={`/components/${row.componentId}`} className="font-medium hover:underline">
                {row.componentName}@{row.componentVersion}
              </Link>
              <div className="mt-1 font-mono text-xs text-muted-foreground">{row.componentPurl}</div>
            </div>
            <div className="mt-4">
              <p className="mb-1 text-xs uppercase tracking-wide text-muted-foreground">
                Exposed in
              </p>
              <Table>
                <THead>
                  <TR>
                    <TH>Project</TH>
                    <TH>Version</TH>
                  </TR>
                </THead>
                <TBody>
                  {exposedVersions.map((v) => (
                    <TR key={v.versionId}>
                      <TD>
                        <Link href={`/projects/${v.projectId}`} className="hover:underline">
                          {v.projectName}
                        </Link>
                      </TD>
                      <TD>{v.versionLabel}</TD>
                    </TR>
                  ))}
                </TBody>
              </Table>
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>VEX analysis</CardTitle>
        </CardHeader>
        <CardContent>
          <AnalysisForm findingId={row.findingId} userRole={ctx.user.role} />
          {history.length > 0 ? (
            <div className="mt-6">
              <p className="mb-2 text-xs uppercase tracking-wide text-muted-foreground">History</p>
              <ul className="space-y-2 text-sm">
                {history.map((h) => (
                  <li key={h.id} className="rounded-md border border-border p-2">
                    <div className="flex items-center justify-between">
                      <span className="font-medium">{h.state}</span>
                      <span className="text-xs text-muted-foreground">{formatDateTime(h.updatedAt)}</span>
                    </div>
                    <div className="text-xs text-muted-foreground">
                      {h.justification ?? "—"} · {h.response ?? "—"}
                    </div>
                    {h.detail ? <div className="mt-1 text-sm">{h.detail}</div> : null}
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Remediation</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          {remediation.length ? (
            <ul className="space-y-2">
              {remediation.map((pr) => (
                <li key={pr.id} className="rounded-md border border-border p-2">
                  <div className="flex items-center justify-between gap-3">
                    <span className="font-medium">PR {pr.state}</span>
                    <span className="text-xs text-muted-foreground">
                      {pr.ecosystem} {pr.fromVersion ?? "?"} → {pr.toVersion ?? "?"}
                    </span>
                  </div>
                  {pr.url ? (
                    <a href={pr.url} target="_blank" rel="noreferrer" className="text-xs text-eucalypt-300 hover:underline">
                      {pr.url}
                    </a>
                  ) : null}
                  {pr.error ? <div className="text-xs text-destructive">{pr.error}</div> : null}
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-muted-foreground">No remediation PR has been planned.</p>
          )}
          <form action={createRemediationPlan.bind(null, row.findingId)}>
            <button className="rounded-md bg-primary px-3 py-2 text-sm text-primary-foreground">
              Plan fix PR
            </button>
          </form>
        </CardContent>
      </Card>
    </div>
  );
}
