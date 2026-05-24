import Link from "next/link";
import { and, asc, desc, eq } from "drizzle-orm";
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

export default async function VersionPage({
  params,
}: {
  params: Promise<{ id: string; versionId: string }>;
}) {
  const { id, versionId } = await params;
  const ctx = await requireSession();

  const [version] = await db
    .select({
      versionId: projectVersions.id,
      label: projectVersions.version,
      uploadedAt: projectVersions.uploadedAt,
      projectName: projects.name,
    })
    .from(projectVersions)
    .innerJoin(projects, eq(projects.id, projectVersions.projectId))
    .where(
      and(
        eq(projectVersions.id, versionId),
        eq(projects.organisationId, ctx.organisation.id)
      )
    );
  if (!version) notFound();

  // Component list for this version
  const componentRows = await db
    .select({
      id: components.id,
      name: components.name,
      version: components.version,
      purl: components.purl,
      license: components.licenseExpression,
      isDirect: componentOccurrences.isDirect,
    })
    .from(componentOccurrences)
    .innerJoin(components, eq(components.id, componentOccurrences.componentId))
    .where(eq(componentOccurrences.projectVersionId, versionId))
    .orderBy(asc(components.name));

  // Versions list for the comparison picker
  const allVersions = await db
    .select({ id: projectVersions.id, label: projectVersions.version })
    .from(projectVersions)
    .where(eq(projectVersions.projectId, id))
    .orderBy(desc(projectVersions.uploadedAt));

  return (
    <div className="space-y-6">
      <div>
        <Link href={`/projects/${id}`} className="text-xs text-muted-foreground hover:underline">
          ← {version.projectName}
        </Link>
        <h1 className="text-2xl font-semibold tracking-tight">
          {version.projectName} · {version.label}
        </h1>
        <div className="mt-1 flex gap-3 text-xs text-muted-foreground">
          <a
            href={`/api/v1/vex/${versionId}`}
            className="underline"
            target="_blank"
            rel="noreferrer"
          >
            Export VEX
          </a>
          <span>·</span>
          <span>{componentRows.length} components</span>
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Compare with another version</CardTitle>
        </CardHeader>
        <CardContent>
          <form action={`/projects/${id}/compare`} className="flex items-center gap-3 text-sm">
            <input type="hidden" name="left" value={versionId} />
            <span>{version.label}</span>
            <span className="text-muted-foreground">vs</span>
            <select name="right" className="rounded-md border border-input bg-background px-2 py-1">
              {allVersions
                .filter((v) => v.id !== versionId)
                .map((v) => (
                  <option key={v.id} value={v.id}>
                    {v.label}
                  </option>
                ))}
            </select>
            <button type="submit" className="rounded-md bg-primary px-3 py-1 text-primary-foreground">
              Compare
            </button>
          </form>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Components</CardTitle>
        </CardHeader>
        <CardContent className="p-0">
          <Table>
            <THead>
              <TR>
                <TH>Name</TH>
                <TH>Version</TH>
                <TH>License</TH>
                <TH>Type</TH>
                <TH>Findings</TH>
              </TR>
            </THead>
            <TBody>
              {await Promise.all(
                componentRows.map(async (c) => {
                  const sev = await db
                    .select({ severity: vulnerabilities.severity })
                    .from(findings)
                    .innerJoin(vulnerabilities, eq(vulnerabilities.id, findings.vulnerabilityId))
                    .where(eq(findings.componentId, c.id));
                  const worst = worstSeverity(sev.map((s) => s.severity));
                  return (
                    <TR key={c.id}>
                      <TD>
                        <Link href={`/components/${c.id}`} className="hover:underline">
                          {c.name}
                        </Link>
                      </TD>
                      <TD className="text-muted-foreground">{c.version}</TD>
                      <TD className="text-muted-foreground">{c.license ?? "—"}</TD>
                      <TD className="text-muted-foreground">{c.isDirect ? "direct" : "transitive"}</TD>
                      <TD>{worst ? <SeverityBadge severity={worst} /> : "—"}</TD>
                    </TR>
                  );
                })
              )}
            </TBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}

const RANK = ["none", "low", "medium", "high", "critical"];
function worstSeverity(items: string[]): string | null {
  let best = -1;
  for (const s of items) {
    const idx = RANK.indexOf(s);
    if (idx > best) best = idx;
  }
  return best <= 0 ? null : RANK[best];
}
