import { and, eq } from "drizzle-orm";
import { db } from "@/db";
import {
  componentOccurrences,
  components,
  findingRemediationPrs,
  findings,
  projectRepositories,
  projectVersions,
  projects,
  vulnerabilities,
} from "@/db/schema";
import { fixedVersionFromRanges, ecosystemManifest } from "./versions";

export async function planRemediationForFinding(
  organisationId: string,
  findingId: string
): Promise<{ state: "planned" | "failed"; url: string | null; reason?: string }> {
  const [row] = await db
    .select({
      projectId: projects.id,
      findingId: findings.id,
      componentId: components.id,
      componentName: components.name,
      componentVersion: components.version,
      ecosystem: components.ecosystem,
      affectedRanges: vulnerabilities.affectedRanges,
      isDirect: componentOccurrences.isDirect,
    })
    .from(findings)
    .innerJoin(components, eq(components.id, findings.componentId))
    .innerJoin(componentOccurrences, eq(componentOccurrences.componentId, components.id))
    .innerJoin(projectVersions, eq(projectVersions.id, componentOccurrences.projectVersionId))
    .innerJoin(projects, eq(projects.id, projectVersions.projectId))
    .innerJoin(vulnerabilities, eq(vulnerabilities.id, findings.vulnerabilityId))
    .where(and(eq(findings.id, findingId), eq(findings.organisationId, organisationId)))
    .limit(1);
  if (!row) throw new Error("finding not found");
  const fixedVersion = fixedVersionFromRanges(row.affectedRanges);
  const manifest = ecosystemManifest(row.ecosystem);
  if (!row.isDirect || !fixedVersion || !manifest || !row.ecosystem) {
    const [failed] = await db
      .insert(findingRemediationPrs)
      .values({
        findingId,
        state: "failed",
        ecosystem: row.ecosystem ?? "unknown",
        fromVersion: row.componentVersion,
        toVersion: fixedVersion,
        error: "Finding is not a direct dependency with a known fixed version",
      })
      .returning();
    return { state: "failed", url: failed.url, reason: failed.error ?? undefined };
  }
  const [repo] = await db
    .select()
    .from(projectRepositories)
    .where(eq(projectRepositories.projectId, row.projectId))
    .limit(1);
  const branch = `mallee/${row.ecosystem}-${row.componentName}-${fixedVersion}`.replace(/[^A-Za-z0-9/_-]/g, "-");
  const url = repo ? `https://github.com/${repo.owner}/${repo.repo}/pulls?q=head:${encodeURIComponent(branch)}` : null;
  const [planned] = await db
    .insert(findingRemediationPrs)
    .values({
      findingId,
      projectRepositoryId: repo?.id,
      state: repo ? "planned" : "failed",
      url,
      branchName: branch,
      ecosystem: row.ecosystem,
      fromVersion: row.componentVersion,
      toVersion: fixedVersion,
      error: repo ? null : "No repository is linked to this project",
    })
    .returning();
  return { state: planned.state === "failed" ? "failed" : "planned", url: planned.url };
}
