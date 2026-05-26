import Link from "next/link";
import { and, desc, eq, sql } from "drizzle-orm";
import { notFound } from "next/navigation";
import { db } from "@/db";
import {
  componentOccurrences,
  components,
  findings,
  policyViolations,
  policies,
  projectRepositories,
  projectVersions,
  projects,
  watchedSources,
  vulnerabilities,
} from "@/db/schema";
import { requireSession } from "@/lib/auth-helpers";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, THead, TBody, TR, TH, TD } from "@/components/ui/table";
import { SeverityBadge } from "@/components/severity-badge";
import { formatDateTime } from "@/lib/utils";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Button } from "@/components/ui/button";
import { addProjectRepository, addWatchedSource } from "./actions";

export default async function ProjectPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  const ctx = await requireSession();

  const [project] = await db
    .select()
    .from(projects)
    .where(and(eq(projects.id, id), eq(projects.organisationId, ctx.organisation.id)));
  if (!project) notFound();

  const versions = await db
    .select({
      id: projectVersions.id,
      version: projectVersions.version,
      uploadedAt: projectVersions.uploadedAt,
      sbomSpecVersion: projectVersions.sbomSpecVersion,
      isLatest: projectVersions.isLatest,
      failingPolicy: projectVersions.failingPolicy,
      componentCount: sql<number>`(
        select count(*) from component_occurrences
        where project_version_id = ${projectVersions.id}
      )::int`,
    })
    .from(projectVersions)
    .where(eq(projectVersions.projectId, id))
    .orderBy(desc(projectVersions.uploadedAt));

  const latestId = versions.find((v) => v.isLatest)?.id;

  const violations = latestId
    ? await db
        .select({
          id: policyViolations.id,
          detail: policyViolations.detail,
          type: policyViolations.violationType,
          policyName: policies.name,
        })
        .from(policyViolations)
        .innerJoin(policies, eq(policies.id, policyViolations.policyId))
        .where(eq(policyViolations.projectVersionId, latestId))
    : [];

  const findingsForLatest = latestId
    ? await db
        .select({
          findingId: findings.id,
          sourceId: vulnerabilities.sourceId,
          severity: vulnerabilities.severity,
          componentName: components.name,
          componentVersion: components.version,
        })
        .from(findings)
        .innerJoin(vulnerabilities, eq(vulnerabilities.id, findings.vulnerabilityId))
        .innerJoin(components, eq(components.id, findings.componentId))
        .innerJoin(componentOccurrences, eq(componentOccurrences.componentId, components.id))
        .where(
          and(
            eq(findings.organisationId, ctx.organisation.id),
            eq(componentOccurrences.projectVersionId, latestId)
          )
        )
        .orderBy(desc(vulnerabilities.cvssScore))
        .limit(50)
    : [];

  const watched = await db
    .select()
    .from(watchedSources)
    .where(eq(watchedSources.projectId, id));

  const repositories = await db
    .select()
    .from(projectRepositories)
    .where(eq(projectRepositories.projectId, id));

  return (
    <div className="space-y-6">
      <div>
        <Link href="/projects" className="text-xs text-muted-foreground hover:underline">
          ← Projects
        </Link>
        <h1 className="text-2xl font-semibold tracking-tight">{project.name}</h1>
        <p className="text-sm text-muted-foreground">{project.description ?? project.classifier}</p>
      </div>

      <div className="grid gap-6 md:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Versions</CardTitle>
          </CardHeader>
          <CardContent className="p-0">
            <Table>
              <THead>
                <TR>
                  <TH>Version</TH>
                  <TH>Uploaded</TH>
                  <TH>Components</TH>
                  <TH>Spec</TH>
                  <TH>Policy</TH>
                </TR>
              </THead>
              <TBody>
                {versions.map((v) => (
                  <TR key={v.id}>
                    <TD>
                      <Link
                        href={`/projects/${id}/versions/${v.id}`}
                        className="hover:underline"
                      >
                        {v.version} {v.isLatest ? <span className="text-xs text-eucalypt-400">latest</span> : null}
                      </Link>
                    </TD>
                    <TD className="text-muted-foreground">{formatDateTime(v.uploadedAt)}</TD>
                    <TD>{v.componentCount}</TD>
                    <TD className="text-muted-foreground">{v.sbomSpecVersion ?? "—"}</TD>
                    <TD>
                      {v.failingPolicy ? (
                        <SeverityBadge severity="critical" />
                      ) : (
                        <span className="text-xs text-muted-foreground">pass</span>
                      )}
                    </TD>
                  </TR>
                ))}
              </TBody>
            </Table>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Policy violations on latest</CardTitle>
          </CardHeader>
          <CardContent>
            {violations.length === 0 ? (
              <p className="text-sm text-muted-foreground">No active violations.</p>
            ) : (
              <ul className="space-y-2 text-sm">
                {violations.map((v) => (
                  <li key={v.id}>
                    <span className="font-medium">{v.policyName}</span>
                    <span className="text-muted-foreground"> · {v.type}</span>
                    <div className="text-xs text-muted-foreground">{v.detail}</div>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Findings on the latest version</CardTitle>
        </CardHeader>
        <CardContent className="p-0">
          {findingsForLatest.length === 0 ? (
            <p className="px-4 py-6 text-sm text-muted-foreground">
              No findings on the latest version.
            </p>
          ) : (
            <Table>
              <THead>
                <TR>
                  <TH>Severity</TH>
                  <TH>Vulnerability</TH>
                  <TH>Component</TH>
                </TR>
              </THead>
              <TBody>
                {findingsForLatest.map((f) => (
                  <TR key={f.findingId}>
                    <TD><SeverityBadge severity={f.severity} /></TD>
                    <TD>
                      <Link href={`/findings/${f.findingId}`} className="hover:underline">
                        {f.sourceId}
                      </Link>
                    </TD>
                    <TD className="text-muted-foreground">
                      {f.componentName}@{f.componentVersion}
                    </TD>
                  </TR>
                ))}
              </TBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <div className="grid gap-6 md:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Watched sources</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            {watched.length ? (
              <ul className="space-y-2 text-sm">
                {watched.map((source) => (
                  <li key={source.id} className="rounded-md border border-border p-2">
                    <div className="flex items-center justify-between gap-3">
                      <span className="font-mono text-xs">{source.url}</span>
                      <span className="text-xs text-muted-foreground">{source.lastStatus}</span>
                    </div>
                    {source.lastError ? (
                      <div className="mt-1 text-xs text-destructive">{source.lastError}</div>
                    ) : null}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-sm text-muted-foreground">No watched sources.</p>
            )}
            <form action={addWatchedSource.bind(null, id)} className="grid gap-3 text-sm">
              <div className="grid gap-2 md:grid-cols-2">
                <select name="kind" className="rounded-md border border-input bg-background px-3 py-2">
                  <option value="git">Git repository</option>
                  <option value="oci">OCI image</option>
                </select>
                <Input name="refreshIntervalMinutes" type="number" defaultValue={1440} min={30} />
              </div>
              <Input name="url" placeholder="https://github.com/org/repo.git or nginx:latest" />
              <Input name="credentials" type="password" placeholder="optional token" />
              <Button type="submit">Add watched source</Button>
            </form>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Repositories</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            {repositories.length ? (
              <ul className="space-y-2 text-sm">
                {repositories.map((repo) => (
                  <li key={repo.id} className="rounded-md border border-border p-2">
                    <div className="font-medium">{repo.owner}/{repo.repo}</div>
                    <div className="text-xs text-muted-foreground">
                      {repo.ecosystem ?? "any ecosystem"} · {repo.manifestPath ?? "auto manifest"}
                    </div>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-sm text-muted-foreground">No repositories linked.</p>
            )}
            <form action={addProjectRepository.bind(null, id)} className="grid gap-3 text-sm">
              <div className="grid gap-2 md:grid-cols-2">
                <div>
                  <Label htmlFor="owner">Owner</Label>
                  <Input id="owner" name="owner" />
                </div>
                <div>
                  <Label htmlFor="repo">Repo</Label>
                  <Input id="repo" name="repo" />
                </div>
              </div>
              <div className="grid gap-2 md:grid-cols-3">
                <Input name="defaultBranch" placeholder="main" />
                <Input name="ecosystem" placeholder="npm" />
                <Input name="manifestPath" placeholder="package.json" />
              </div>
              <Button type="submit">Link repository</Button>
            </form>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
