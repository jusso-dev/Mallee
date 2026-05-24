import Link from "next/link";
import { and, count, desc, eq, sql } from "drizzle-orm";
import { db } from "@/db";
import {
  components,
  componentOccurrences,
  findings,
  projects,
  projectVersions,
  vulnerabilities,
} from "@/db/schema";
import { requireSession } from "@/lib/auth-helpers";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, THead, TBody, TR, TH, TD } from "@/components/ui/table";
import { SeverityBadge } from "@/components/severity-badge";
import { formatDateTime } from "@/lib/utils";
import { UploadCard } from "./upload-card";

export default async function ProjectsPage() {
  const ctx = await requireSession();

  // Severity counts per project (latest version only).
  const sevCounts = await db
    .select({
      projectId: projects.id,
      severity: vulnerabilities.severity,
      value: sql<number>`count(distinct ${findings.id})::int`,
    })
    .from(projects)
    .innerJoin(
      projectVersions,
      and(eq(projectVersions.projectId, projects.id), eq(projectVersions.isLatest, true))
    )
    .innerJoin(componentOccurrences, eq(componentOccurrences.projectVersionId, projectVersions.id))
    .innerJoin(components, eq(components.id, componentOccurrences.componentId))
    .innerJoin(findings, and(eq(findings.componentId, components.id), eq(findings.state, "active")))
    .innerJoin(vulnerabilities, eq(vulnerabilities.id, findings.vulnerabilityId))
    .where(eq(projects.organisationId, ctx.organisation.id))
    .groupBy(projects.id, vulnerabilities.severity);

  const sevByProject = new Map<string, Record<string, number>>();
  for (const row of sevCounts) {
    if (!sevByProject.has(row.projectId)) sevByProject.set(row.projectId, {});
    sevByProject.get(row.projectId)![row.severity] = row.value;
  }

  const list = await db
    .select({
      id: projects.id,
      name: projects.name,
      classifier: projects.classifier,
      latestVersion: projectVersions.version,
      uploadedAt: projectVersions.uploadedAt,
      failingPolicy: projectVersions.failingPolicy,
    })
    .from(projects)
    .leftJoin(
      projectVersions,
      and(eq(projectVersions.projectId, projects.id), eq(projectVersions.isLatest, true))
    )
    .where(eq(projects.organisationId, ctx.organisation.id))
    .orderBy(desc(projectVersions.uploadedAt));

  return (
    <div className="space-y-6">
      <div className="flex items-end justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Projects</h1>
          <p className="text-sm text-muted-foreground">
            Each upload becomes a new version. History is preserved.
          </p>
        </div>
      </div>

      <UploadCard />

      <Card>
        <CardHeader>
          <CardTitle>Portfolio</CardTitle>
        </CardHeader>
        <CardContent className="p-0">
          {list.length === 0 ? (
            <p className="px-4 py-6 text-sm text-muted-foreground">
              No projects yet. Use the upload above or push an SBOM through the API.
            </p>
          ) : (
            <Table>
              <THead>
                <TR>
                  <TH>Name</TH>
                  <TH>Classifier</TH>
                  <TH>Latest</TH>
                  <TH>Uploaded</TH>
                  <TH>Critical</TH>
                  <TH>High</TH>
                  <TH>Medium</TH>
                  <TH>Low</TH>
                  <TH>Policy</TH>
                </TR>
              </THead>
              <TBody>
                {list.map((p) => {
                  const sev = sevByProject.get(p.id) ?? {};
                  return (
                    <TR key={p.id}>
                      <TD>
                        <Link href={`/projects/${p.id}`} className="hover:underline">
                          {p.name}
                        </Link>
                      </TD>
                      <TD className="text-muted-foreground">{p.classifier}</TD>
                      <TD>{p.latestVersion ?? "—"}</TD>
                      <TD className="text-muted-foreground">{formatDateTime(p.uploadedAt)}</TD>
                      <TD>{sev.critical ?? 0}</TD>
                      <TD>{sev.high ?? 0}</TD>
                      <TD>{sev.medium ?? 0}</TD>
                      <TD>{sev.low ?? 0}</TD>
                      <TD>
                        {p.failingPolicy ? (
                          <SeverityBadge severity="critical" />
                        ) : (
                          <span className="text-xs text-muted-foreground">pass</span>
                        )}
                      </TD>
                    </TR>
                  );
                })}
              </TBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
