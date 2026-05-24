"use client";

import { useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { createToken } from "./actions";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

const SCOPES = ["bom:write", "project:read", "finding:read"];

export function TokenForm({ canWrite }: { canWrite: boolean }) {
  const router = useRouter();
  const [pending, startTransition] = useTransition();
  const [newToken, setNewToken] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  if (!canWrite) return null;

  async function onSubmit(form: FormData) {
    setError(null);
    setNewToken(null);
    startTransition(async () => {
      try {
        const token = await createToken(form);
        setNewToken(token);
        router.refresh();
      } catch (err) {
        setError((err as Error).message);
      }
    });
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>New token</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3">
        <form action={onSubmit} className="grid gap-3 md:grid-cols-[1fr_auto] md:items-end">
          <div className="space-y-1">
            <Label>Name</Label>
            <Input name="name" required placeholder="ci-pipeline" />
          </div>
          <div className="space-y-1 md:col-span-1">
            <Label>Scopes</Label>
            <div className="flex flex-wrap gap-3 text-sm">
              {SCOPES.map((s) => (
                <label key={s} className="inline-flex items-center gap-1">
                  <input type="checkbox" name="scopes" value={s} defaultChecked />
                  {s}
                </label>
              ))}
            </div>
          </div>
          <Button type="submit" disabled={pending} className="md:col-span-2">
            {pending ? "Creating…" : "Create token"}
          </Button>
        </form>
        {newToken ? (
          <div className="rounded-md border border-eucalypt-600 bg-eucalypt-900/40 p-3 text-sm">
            <p className="mb-1 text-xs uppercase tracking-wide text-eucalypt-200">
              Token (copy now, you will not see it again)
            </p>
            <code className="block break-all font-mono text-eucalypt-50">{newToken}</code>
          </div>
        ) : null}
        {error ? <p className="text-sm text-destructive">{error}</p> : null}
      </CardContent>
    </Card>
  );
}
