import Link from "next/link";
import { and, eq, ilike, or, sql, type SQL } from "drizzle-orm";
import { db } from "@/db";
import { components } from "@/db/schema";
import { requireSession } from "@/lib/auth-helpers";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, THead, TBody, TR, TH, TD } from "@/components/ui/table";

export default async function ComponentsPage({
  searchParams,
}: {
  searchParams: Promise<{ q?: string }>;
}) {
  const ctx = await requireSession();
  const sp = await searchParams;
  const q = sp.q?.trim();

  let filter: SQL = eq(components.organisationId, ctx.organisation.id);
  if (q) {
    const orClause = or(
      ilike(components.name, `%${q}%`),
      ilike(components.purl, `%${q}%`),
      ilike(components.ecosystem, `%${q}%`),
      ilike(components.licenseExpression, `%${q}%`)
    ) as SQL;
    filter = and(filter, orClause) as SQL;
  }

  const rows = await db
    .select({
      id: components.id,
      name: components.name,
      version: components.version,
      ecosystem: components.ecosystem,
      license: components.licenseExpression,
      usage: sql<number>`(
        select count(*) from component_occurrences
        where component_occurrences.component_id = ${components.id}
      )::int`,
    })
    .from(components)
    .where(filter)
    .limit(500);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Components</h1>
        <p className="text-sm text-muted-foreground">
          Deduplicated across every project version.
        </p>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Search</CardTitle>
        </CardHeader>
        <CardContent>
          <form className="flex gap-2">
            <input
              type="text"
              name="q"
              defaultValue={q ?? ""}
              placeholder="name, purl, ecosystem, license…"
              className="flex-1 rounded-md border border-input bg-background px-3 py-1 text-sm"
            />
            <button type="submit" className="rounded-md bg-primary px-3 py-1 text-sm text-primary-foreground">
              Search
            </button>
          </form>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Results ({rows.length})</CardTitle>
        </CardHeader>
        <CardContent className="p-0">
          <Table>
            <THead>
              <TR>
                <TH>Name</TH>
                <TH>Version</TH>
                <TH>Ecosystem</TH>
                <TH>License</TH>
                <TH>Used in</TH>
              </TR>
            </THead>
            <TBody>
              {rows.map((c) => (
                <TR key={c.id}>
                  <TD>
                    <Link href={`/components/${c.id}`} className="hover:underline">
                      {c.name}
                    </Link>
                  </TD>
                  <TD className="text-muted-foreground">{c.version}</TD>
                  <TD className="text-muted-foreground">{c.ecosystem ?? "—"}</TD>
                  <TD className="text-muted-foreground">{c.license ?? "—"}</TD>
                  <TD>{c.usage}</TD>
                </TR>
              ))}
            </TBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}
