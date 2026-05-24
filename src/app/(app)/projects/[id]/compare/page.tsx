import Link from "next/link";
import { and, eq } from "drizzle-orm";
import { db } from "@/db";
import {
  componentOccurrences,
  components,
  projectVersions,
  projects,
} from "@/db/schema";
import { requireSession } from "@/lib/auth-helpers";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { notFound } from "next/navigation";

export default async function ComparePage({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<{ left?: string; right?: string }>;
}) {
  const { id } = await params;
  const sp = await searchParams;
  const ctx = await requireSession();
  if (!sp.left || !sp.right) notFound();

  const [leftMeta] = await db
    .select({ label: projectVersions.version })
    .from(projectVersions)
    .innerJoin(projects, eq(projects.id, projectVersions.projectId))
    .where(
      and(eq(projectVersions.id, sp.left), eq(projects.organisationId, ctx.organisation.id))
    );
  const [rightMeta] = await db
    .select({ label: projectVersions.version })
    .from(projectVersions)
    .innerJoin(projects, eq(projects.id, projectVersions.projectId))
    .where(
      and(eq(projectVersions.id, sp.right), eq(projects.organisationId, ctx.organisation.id))
    );
  if (!leftMeta || !rightMeta) notFound();

  const fetchComponents = async (versionId: string) =>
    db
      .select({
        id: components.id,
        name: components.name,
        version: components.version,
      })
      .from(componentOccurrences)
      .innerJoin(components, eq(components.id, componentOccurrences.componentId))
      .where(eq(componentOccurrences.projectVersionId, versionId));

  const leftSet = await fetchComponents(sp.left);
  const rightSet = await fetchComponents(sp.right);

  const leftByName = new Map(leftSet.map((c) => [c.name, c]));
  const rightByName = new Map(rightSet.map((c) => [c.name, c]));

  const added: typeof rightSet = [];
  const removed: typeof leftSet = [];
  const bumped: { name: string; from: string; to: string }[] = [];

  for (const r of rightSet) {
    const l = leftByName.get(r.name);
    if (!l) added.push(r);
    else if (l.version !== r.version) bumped.push({ name: r.name, from: l.version, to: r.version });
  }
  for (const l of leftSet) {
    if (!rightByName.has(l.name)) removed.push(l);
  }

  return (
    <div className="space-y-6">
      <div>
        <Link href={`/projects/${id}`} className="text-xs text-muted-foreground hover:underline">
          ← Project
        </Link>
        <h1 className="text-2xl font-semibold tracking-tight">
          Compare {leftMeta.label} → {rightMeta.label}
        </h1>
      </div>

      <div className="grid gap-6 md:grid-cols-3">
        <Card>
          <CardHeader>
            <CardTitle>Added ({added.length})</CardTitle>
          </CardHeader>
          <CardContent>
            <ul className="space-y-1 text-sm">
              {added.map((c) => (
                <li key={c.id}>{c.name}@{c.version}</li>
              ))}
              {!added.length ? <li className="text-muted-foreground">None.</li> : null}
            </ul>
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>Removed ({removed.length})</CardTitle>
          </CardHeader>
          <CardContent>
            <ul className="space-y-1 text-sm">
              {removed.map((c) => (
                <li key={c.id}>{c.name}@{c.version}</li>
              ))}
              {!removed.length ? <li className="text-muted-foreground">None.</li> : null}
            </ul>
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>Bumped ({bumped.length})</CardTitle>
          </CardHeader>
          <CardContent>
            <ul className="space-y-1 text-sm">
              {bumped.map((b) => (
                <li key={b.name}>
                  {b.name} <span className="text-muted-foreground">{b.from} → {b.to}</span>
                </li>
              ))}
              {!bumped.length ? <li className="text-muted-foreground">None.</li> : null}
            </ul>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
