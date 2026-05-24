import { cn } from "@/lib/utils";

type Props = {
  severity: string | null | undefined;
  className?: string;
};

export function SeverityBadge({ severity, className }: Props) {
  const sev = (severity ?? "none").toLowerCase();
  return <span className={cn("sev-badge", `sev-${sev}`, className)}>{sev}</span>;
}
