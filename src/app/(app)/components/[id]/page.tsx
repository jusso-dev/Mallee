import Link from "next/link";
import { and, eq } from "drizzle-orm";
import { notFound } from "next/navigation";
import { db } from "@/db";
import {
  componentOccurrences,
  components,
  findings,
  projectVersions,
  projects,
  vulnerabilities,
} from "@/db/schema";
import { requireSession } from "@/lib/auth-helpers";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, THead, TBody, TR, TH, TD } from "@/components/ui/table";
import { SeverityBadge } from "@/components/severity-badge";
import { EpssBadge } from "@/components/epss-badge";

export default async function ComponentPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  const ctx = await requireSession();

  const [component] = await db
    .select()
    .from(components)
    .where(and(eq(components.id, id), eq(components.organisationId, ctx.organisation.id)));
  if (!component) notFound();

  const occurrences = await db
    .select({
      projectId: projects.id,
      projectName: projects.name,
      versionId: projectVersions.id,
      versionLabel: projectVersions.version,
      isDirect: componentOccurrences.isDirect,
    })
    .from(componentOccurrences)
    .innerJoin(projectVersions, eq(projectVersions.id, componentOccurrences.projectVersionId))
    .innerJoin(projects, eq(projects.id, projectVersions.projectId))
    .where(eq(componentOccurrences.componentId, id));

  const findingsRows = await db
    .select({
      id: findings.id,
      sourceId: vulnerabilities.sourceId,
      severity: vulnerabilities.severity,
      title: vulnerabilities.title,
      cvssScore: vulnerabilities.cvssScore,
      epssScore: vulnerabilities.epssScore,
      epssPercentile: vulnerabilities.epssPercentile,
    })
    .from(findings)
    .innerJoin(vulnerabilities, eq(vulnerabilities.id, findings.vulnerabilityId))
    .where(eq(findings.componentId, id));

  return (
    <div className="space-y-6">
      <div>
        <Link href="/components" className="text-xs text-muted-foreground hover:underline">
          ← Components
        </Link>
        <h1 className="text-2xl font-semibold tracking-tight">
          {component.name}
          <span className="ml-2 text-muted-foreground">@{component.version}</span>
        </h1>
        <p className="text-xs text-muted-foreground">
          {component.purl ?? "no purl"} · {component.ecosystem ?? "no ecosystem"} ·{" "}
          {component.licenseExpression ?? "no licence declared"}
        </p>
      </div>

      <div className="grid gap-6 md:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Used in</CardTitle>
          </CardHeader>
          <CardContent className="p-0">
            <Table>
              <THead>
                <TR>
                  <TH>Project</TH>
                  <TH>Version</TH>
                  <TH>Type</TH>
                </TR>
              </THead>
              <TBody>
                {occurrences.map((o) => (
                  <TR key={o.versionId}>
                    <TD>
                      <Link href={`/projects/${o.projectId}`} className="hover:underline">
                        {o.projectName}
                      </Link>
                    </TD>
                    <TD>{o.versionLabel}</TD>
                    <TD className="text-muted-foreground">{o.isDirect ? "direct" : "transitive"}</TD>
                  </TR>
                ))}
              </TBody>
            </Table>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Findings ({findingsRows.length})</CardTitle>
          </CardHeader>
          <CardContent className="p-0">
            <Table>
              <THead>
                <TR>
                  <TH>Severity</TH>
                  <TH>Vulnerability</TH>
                  <TH>CVSS</TH>
                  <TH>EPSS</TH>
                </TR>
              </THead>
              <TBody>
                {findingsRows.map((f) => (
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
                  </TR>
                ))}
              </TBody>
            </Table>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
