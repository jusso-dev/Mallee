import { eq } from "drizzle-orm";
import { db } from "@/db";
import { policies, policyViolations } from "@/db/schema";
import { requireSession } from "@/lib/auth-helpers";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, THead, TBody, TR, TH, TD } from "@/components/ui/table";
import { describePolicy } from "@/lib/policy/evaluator";
import { PolicyForm } from "./policy-form";

export default async function PoliciesPage() {
  const ctx = await requireSession();
  const rows = await db
    .select()
    .from(policies)
    .where(eq(policies.organisationId, ctx.organisation.id));
  const violations = await db.select({ id: policyViolations.id }).from(policyViolations);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Policies</h1>
        <p className="text-sm text-muted-foreground">
          Enforced on every SBOM upload and on every continuous analysis pass.
        </p>
      </div>

      <PolicyForm canWrite={ctx.user.role !== "read_only"} />

      <Card>
        <CardHeader>
          <CardTitle>Active policies ({rows.length})</CardTitle>
        </CardHeader>
        <CardContent className="p-0">
          <Table>
            <THead>
              <TR>
                <TH>Name</TH>
                <TH>Action</TH>
                <TH>Conditions</TH>
                <TH>Active</TH>
              </TR>
            </THead>
            <TBody>
              {rows.map((p) => (
                <TR key={p.id}>
                  <TD>{p.name}</TD>
                  <TD className="uppercase text-xs text-muted-foreground">{p.action}</TD>
                  <TD className="text-muted-foreground">{describePolicy(p)}</TD>
                  <TD>{p.isActive ? "yes" : "no"}</TD>
                </TR>
              ))}
            </TBody>
          </Table>
        </CardContent>
      </Card>

      <p className="text-xs text-muted-foreground">
        Total recorded violations across all versions: {violations.length}
      </p>
    </div>
  );
}
