"use client";

import { useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { createPolicy } from "./actions";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

export function PolicyForm({ canWrite }: { canWrite: boolean }) {
  const router = useRouter();
  const [pending, startTransition] = useTransition();
  const [error, setError] = useState<string | null>(null);
  if (!canWrite) return null;

  async function onSubmit(form: FormData) {
    setError(null);
    startTransition(async () => {
      try {
        await createPolicy(form);
        router.refresh();
      } catch (err) {
        setError((err as Error).message);
      }
    });
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>New policy</CardTitle>
      </CardHeader>
      <CardContent>
        <form action={onSubmit} className="grid gap-3 md:grid-cols-6">
          <div className="md:col-span-2 space-y-1">
            <Label>Name</Label>
            <Input name="name" required placeholder="No criticals over 30 days" />
          </div>
          <div className="space-y-1">
            <Label>Max severity</Label>
            <select name="maxSeverity" className="h-9 w-full rounded-md border border-input bg-background px-2 text-sm">
              <option value="">—</option>
              <option value="low">low</option>
              <option value="medium">medium</option>
              <option value="high">high</option>
              <option value="critical">critical</option>
            </select>
          </div>
          <div className="space-y-1">
            <Label>Max age (days)</Label>
            <Input name="maxAgeDays" type="number" min={0} />
          </div>
          <div className="space-y-1">
            <Label>EPSS &gt;</Label>
            <Input name="epssThreshold" type="number" step="0.01" min={0} max={1} />
          </div>
          <div className="space-y-1">
            <Label>Action</Label>
            <select name="action" className="h-9 w-full rounded-md border border-input bg-background px-2 text-sm">
              <option value="inform">inform</option>
              <option value="warn">warn</option>
              <option value="fail">fail</option>
            </select>
          </div>
          <label className="flex items-center gap-2 text-sm md:col-span-2">
            <input name="requireReachable" type="checkbox" />
            Only apply to reachable findings
          </label>
          <div className="md:col-span-3 space-y-1">
            <Label>Disallowed licenses (comma separated)</Label>
            <Input name="disallowedLicenses" placeholder="GPL-3.0, AGPL-3.0" />
          </div>
          <div className="md:col-span-3 space-y-1">
            <Label>Allowed-only licenses (comma separated)</Label>
            <Input name="allowedLicensesOnly" placeholder="MIT, Apache-2.0, BSD" />
          </div>
          <div className="md:col-span-6">
            <Button type="submit" disabled={pending}>
              {pending ? "Saving…" : "Create policy"}
            </Button>
            {error ? <span className="ml-3 text-sm text-destructive">{error}</span> : null}
          </div>
        </form>
      </CardContent>
    </Card>
  );
}
