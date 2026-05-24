import { eq } from "drizzle-orm";
import { db } from "@/db";
import { notificationRules } from "@/db/schema";
import { requireSession } from "@/lib/auth-helpers";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, THead, TBody, TR, TH, TD } from "@/components/ui/table";
import { RuleForm } from "./rule-form";

export default async function NotificationsPage() {
  const ctx = await requireSession();
  const rows = await db
    .select()
    .from(notificationRules)
    .where(eq(notificationRules.organisationId, ctx.organisation.id));

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Notifications</h1>
        <p className="text-sm text-muted-foreground">
          Route events to email, Slack, or any webhook.
        </p>
      </div>

      <RuleForm canWrite={ctx.user.role !== "read_only"} />

      <Card>
        <CardHeader>
          <CardTitle>Rules ({rows.length})</CardTitle>
        </CardHeader>
        <CardContent className="p-0">
          <Table>
            <THead>
              <TR>
                <TH>Name</TH>
                <TH>Trigger</TH>
                <TH>Channel</TH>
                <TH>Target</TH>
                <TH>Active</TH>
              </TR>
            </THead>
            <TBody>
              {rows.map((r) => (
                <TR key={r.id}>
                  <TD>{r.name}</TD>
                  <TD className="text-muted-foreground">{r.trigger}</TD>
                  <TD className="text-muted-foreground">{r.channel}</TD>
                  <TD className="font-mono text-xs">{r.target}</TD>
                  <TD>{r.isActive ? "yes" : "no"}</TD>
                </TR>
              ))}
            </TBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}
