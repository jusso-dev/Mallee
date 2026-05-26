import { cn } from "@/lib/utils";

export function EpssBadge({
  score,
  percentile,
  className,
}: {
  score: number | null | undefined;
  percentile?: number | null;
  className?: string;
}) {
  if (score == null) {
    return <span className={cn("text-muted-foreground", className)}>—</span>;
  }
  const tone =
    score >= 0.5
      ? "border-red-400/40 bg-red-500/10 text-red-200"
      : score >= 0.1
        ? "border-amber-400/40 bg-amber-500/10 text-amber-100"
        : "border-eucalypt-400/30 bg-eucalypt-500/10 text-eucalypt-100";
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-medium tabular-nums",
        tone,
        className
      )}
      title={percentile != null ? `Percentile ${(percentile * 100).toFixed(1)}%` : undefined}
    >
      {(score * 100).toFixed(1)}%
    </span>
  );
}
