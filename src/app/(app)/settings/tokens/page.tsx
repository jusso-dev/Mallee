import { eq } from "drizzle-orm";
import { db } from "@/db";
import { apiTokens } from "@/db/schema";
import { requireSession } from "@/lib/auth-helpers";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, THead, TBody, TR, TH, TD } from "@/components/ui/table";
import { TokenForm } from "./token-form";
import { formatDateTime } from "@/lib/utils";

export default async function TokensPage() {
  const ctx = await requireSession();
  const rows = await db
    .select({
      id: apiTokens.id,
      name: apiTokens.name,
      scopes: apiTokens.scopes,
      createdAt: apiTokens.createdAt,
      lastUsedAt: apiTokens.lastUsedAt,
    })
    .from(apiTokens)
    .where(eq(apiTokens.organisationId, ctx.organisation.id));

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">API tokens</h1>
        <p className="text-sm text-muted-foreground">
          Use these for CI uploads and automation. Tokens are shown once at creation.
        </p>
      </div>

      <TokenForm canWrite={ctx.user.role === "admin"} />

      <Card>
        <CardHeader>
          <CardTitle>Existing tokens ({rows.length})</CardTitle>
        </CardHeader>
        <CardContent className="p-0">
          <Table>
            <THead>
              <TR>
                <TH>Name</TH>
                <TH>Scopes</TH>
                <TH>Created</TH>
                <TH>Last used</TH>
              </TR>
            </THead>
            <TBody>
              {rows.map((t) => (
                <TR key={t.id}>
                  <TD>{t.name}</TD>
                  <TD className="font-mono text-xs text-muted-foreground">
                    {(t.scopes as string[]).join(", ")}
                  </TD>
                  <TD className="text-muted-foreground">{formatDateTime(t.createdAt)}</TD>
                  <TD className="text-muted-foreground">{formatDateTime(t.lastUsedAt)}</TD>
                </TR>
              ))}
            </TBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}
