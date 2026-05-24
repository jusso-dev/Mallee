"use client";

import { useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { saveAnalysis } from "./actions";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";

const STATES = [
  "exploitable",
  "in_triage",
  "resolved",
  "false_positive",
  "not_affected",
] as const;

const JUSTIFICATIONS = [
  "code_not_present",
  "code_not_reachable",
  "requires_configuration",
  "requires_dependency",
  "requires_environment",
  "protected_by_mitigation",
  "protected_at_perimeter",
] as const;

const RESPONSES = [
  "can_not_fix",
  "will_not_fix",
  "update",
  "rollback",
  "workaround_available",
] as const;

export function AnalysisForm({
  findingId,
  userRole,
}: {
  findingId: string;
  userRole: string;
}) {
  const router = useRouter();
  const [pending, startTransition] = useTransition();
  const [error, setError] = useState<string | null>(null);

  const readOnly = userRole === "read_only";

  async function onSubmit(form: FormData) {
    setError(null);
    startTransition(async () => {
      try {
        await saveAnalysis(findingId, form);
        router.refresh();
      } catch (err) {
        setError((err as Error).message);
      }
    });
  }

  if (readOnly) {
    return <p className="text-sm text-muted-foreground">Read-only role cannot record analysis.</p>;
  }

  return (
    <form action={onSubmit} className="grid gap-3 md:grid-cols-3">
      <div className="space-y-1">
        <Label>State</Label>
        <select
          name="state"
          required
          className="h-9 w-full rounded-md border border-input bg-background px-2 text-sm"
        >
          {STATES.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
      </div>
      <div className="space-y-1">
        <Label>Justification</Label>
        <select
          name="justification"
          className="h-9 w-full rounded-md border border-input bg-background px-2 text-sm"
        >
          <option value="">—</option>
          {JUSTIFICATIONS.map((j) => (
            <option key={j} value={j}>
              {j}
            </option>
          ))}
        </select>
      </div>
      <div className="space-y-1">
        <Label>Response</Label>
        <select
          name="response"
          className="h-9 w-full rounded-md border border-input bg-background px-2 text-sm"
        >
          <option value="">—</option>
          {RESPONSES.map((r) => (
            <option key={r} value={r}>
              {r}
            </option>
          ))}
        </select>
      </div>
      <div className="md:col-span-3 space-y-1">
        <Label>Detail</Label>
        <textarea
          name="detail"
          rows={3}
          className="w-full rounded-md border border-input bg-background px-2 py-1 text-sm"
        />
      </div>
      <div className="md:col-span-3">
        <Button type="submit" disabled={pending}>
          {pending ? "Saving…" : "Record analysis"}
        </Button>
        {error ? <span className="ml-3 text-sm text-destructive">{error}</span> : null}
      </div>
    </form>
  );
}
