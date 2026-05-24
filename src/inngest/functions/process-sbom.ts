import { eq } from "drizzle-orm";
import { inngest } from "../client";
import { db } from "@/db";
import {
  componentOccurrences,
  components,
  findings,
  projectVersions,
  projects,
  vulnerabilities,
} from "@/db/schema";
import { analyseProjectVersion } from "@/lib/analysis/matcher";
import { evaluatePoliciesForVersion } from "@/lib/policy/evaluator";
import { dispatchEvent } from "@/lib/notifications/sender";

export const processSbom = inngest.createFunction(
  { id: "process-sbom", name: "Process uploaded SBOM" },
  { event: "mallee/sbom.uploaded" },
  async ({ event, step }) => {
    const { organisationId, projectVersionId, projectId } = event.data;

    const analysis = await step.run("run-analysis", () =>
      analyseProjectVersion(organisationId, projectVersionId)
    );

    await step.run("evaluate-policies", () =>
      evaluatePoliciesForVersion(organisationId, projectVersionId)
    );

    await step.run("notify-processed", async () => {
      const [version] = await db
        .select({
          label: projectVersions.version,
          projectName: projects.name,
        })
        .from(projectVersions)
        .innerJoin(projects, eq(projects.id, projectVersions.projectId))
        .where(eq(projectVersions.id, projectVersionId));
      const componentCount = await db.$count(
        componentOccurrences,
        eq(componentOccurrences.projectVersionId, projectVersionId)
      );
      await dispatchEvent({
        type: "sbom_processed",
        organisationId,
        projectId,
        projectName: version?.projectName ?? "unknown",
        versionLabel: version?.label ?? "unknown",
        componentCount,
      });
    });

    // Fire per-finding notifications for any criticals that just landed.
    await step.run("notify-criticals", async () => {
      const newCriticals = await db
        .select({
          vulnerabilityId: vulnerabilities.id,
          sourceId: vulnerabilities.sourceId,
          severity: vulnerabilities.severity,
          name: components.name,
          version: components.version,
        })
        .from(findings)
        .innerJoin(vulnerabilities, eq(vulnerabilities.id, findings.vulnerabilityId))
        .innerJoin(components, eq(components.id, findings.componentId))
        .innerJoin(componentOccurrences, eq(componentOccurrences.componentId, components.id))
        .where(eq(componentOccurrences.projectVersionId, projectVersionId));
      for (const row of newCriticals) {
        if (row.severity === "critical") {
          await dispatchEvent({
            type: "new_critical_finding",
            organisationId,
            projectId,
            vulnerabilityId: row.vulnerabilityId,
            vulnerabilitySourceId: row.sourceId,
            componentName: row.name,
            componentVersion: row.version,
          });
        }
      }
    });

    return analysis;
  }
);
