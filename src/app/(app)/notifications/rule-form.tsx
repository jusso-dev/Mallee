"use client";

import { useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { createRule } from "./actions";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

export function RuleForm({ canWrite }: { canWrite: boolean }) {
  const router = useRouter();
  const [pending, startTransition] = useTransition();
  const [error, setError] = useState<string | null>(null);
  if (!canWrite) return null;

  async function onSubmit(form: FormData) {
    setError(null);
    startTransition(async () => {
      try {
        await createRule(form);
        router.refresh();
      } catch (err) {
        setError((err as Error).message);
      }
    });
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>New rule</CardTitle>
      </CardHeader>
      <CardContent>
        <form action={onSubmit} className="grid gap-3 md:grid-cols-4">
          <div className="space-y-1">
            <Label>Name</Label>
            <Input name="name" required placeholder="Page on critical findings" />
          </div>
          <div className="space-y-1">
            <Label>Trigger</Label>
            <select name="trigger" className="h-9 w-full rounded-md border border-input bg-background px-2 text-sm">
              <option value="new_finding">new_finding</option>
              <option value="new_critical_finding">new_critical_finding</option>
              <option value="policy_violation">policy_violation</option>
              <option value="sbom_processed">sbom_processed</option>
            </select>
          </div>
          <div className="space-y-1">
            <Label>Channel</Label>
            <select name="channel" className="h-9 w-full rounded-md border border-input bg-background px-2 text-sm">
              <option value="email">email</option>
              <option value="slack_webhook">slack_webhook</option>
              <option value="generic_webhook">generic_webhook</option>
            </select>
          </div>
          <div className="space-y-1">
            <Label>Target</Label>
            <Input name="target" required placeholder="security@example.com or https://…" />
          </div>
          <div className="md:col-span-4">
            <Button type="submit" disabled={pending}>
              {pending ? "Saving…" : "Create rule"}
            </Button>
            {error ? <span className="ml-3 text-sm text-destructive">{error}</span> : null}
          </div>
        </form>
      </CardContent>
    </Card>
  );
}
