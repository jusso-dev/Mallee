import { cn } from "@/lib/utils";

export function ReachabilityBadge({
  reachable,
  className,
}: {
  reachable: boolean | null | undefined;
  className?: string;
}) {
  if (reachable == null) {
    return <span className={cn("text-xs text-muted-foreground", className)}>unknown</span>;
  }
  return (
    <span
      className={cn(
        "inline-flex rounded-md border px-2 py-0.5 text-xs font-medium",
        reachable
          ? "border-red-400/40 bg-red-500/10 text-red-100"
          : "border-eucalypt-400/30 bg-eucalypt-500/10 text-eucalypt-100",
        className
      )}
    >
      {reachable ? "reachable" : "not reachable"}
    </span>
  );
}
