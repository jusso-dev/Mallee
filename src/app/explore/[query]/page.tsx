import Link from "next/link";
import { notFound } from "next/navigation";
import { publicComponentDetail } from "@/lib/public-explore";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { SeverityBadge } from "@/components/severity-badge";

export default async function ExploreComponent({
  params,
}: {
  params: Promise<{ query: string }>;
}) {
  const { query } = await params;
  const result = await publicComponentDetail(query);
  if (!result) notFound();
  const { component, counts, vulnerabilities } = result;
  return (
    <main className="mx-auto max-w-5xl space-y-6 px-4 py-8">
      <div>
        <Link href="/" className="text-xs text-muted-foreground hover:underline">
          Mallee public explore
        </Link>
        <h1 className="mt-2 text-2xl font-semibold tracking-tight">
          {component.name}
          <span className="ml-2 text-muted-foreground">@{component.version}</span>
        </h1>
        <p className="font-mono text-xs text-muted-foreground">{component.purl ?? "no purl"}</p>
      </div>

      <div className="grid gap-4 md:grid-cols-4">
        <Stat label="Critical" value={counts.critical ?? 0} severity="critical" />
        <Stat label="High" value={counts.high ?? 0} severity="high" />
        <Stat label="Medium" value={counts.medium ?? 0} severity="medium" />
        <Stat label="Low" value={counts.low ?? 0} severity="low" />
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Public metadata</CardTitle>
        </CardHeader>
        <CardContent className="grid gap-3 text-sm md:grid-cols-3">
          <div>
            <div className="text-muted-foreground">Ecosystem</div>
            <div>{component.ecosystem ?? "unknown"}</div>
          </div>
          <div>
            <div className="text-muted-foreground">License</div>
            <div>{component.licenseExpression ?? "not declared"}</div>
          </div>
          <div>
            <div className="text-muted-foreground">Findings</div>
            <div>{component.findingCount}</div>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Public references</CardTitle>
        </CardHeader>
        <CardContent>
          {vulnerabilities.length === 0 ? (
            <p className="text-sm text-muted-foreground">No public vulnerability references.</p>
          ) : (
            <ul className="space-y-3 text-sm">
              {vulnerabilities.map((vuln) => (
                <li key={vuln.id} className="rounded-md border border-border p-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium">{vuln.id}</span>
                    <SeverityBadge severity={vuln.severity} />
                    {vuln.cves.map((cve) => (
                      <span key={cve} className="font-mono text-xs text-muted-foreground">
                        {cve}
                      </span>
                    ))}
                  </div>
                  <div className="mt-2 space-y-1">
                    {vuln.references.slice(0, 5).map((ref) => (
                      <a
                        key={ref}
                        href={ref}
                        target="_blank"
                        rel="noreferrer"
                        className="block text-xs text-eucalypt-300 hover:underline"
                      >
                        {ref}
                      </a>
                    ))}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </CardContent>
      </Card>
    </main>
  );
}

function Stat({ label, value, severity }: { label: string; value: number; severity: string }) {
  return (
    <Card>
      <CardHeader className="pb-1">
        <CardTitle>{label}</CardTitle>
      </CardHeader>
      <CardContent className="flex items-center justify-between">
        <span className="text-2xl font-semibold tabular-nums">{value}</span>
        <SeverityBadge severity={severity} />
      </CardContent>
    </Card>
  );
}
