import { inngest } from "../client";
import { eq } from "drizzle-orm";
import { db } from "@/db";
import { organisations, projectVersions, projects } from "@/db/schema";
import { updateEpssScores } from "@/lib/epss/update";
import { evaluatePoliciesForVersion } from "@/lib/policy/evaluator";

export const epssRefresh = inngest.createFunction(
  { id: "epss-refresh", name: "Refresh EPSS scores" },
  [{ cron: "0 3 * * *" }, { event: "mallee/epss.refresh.requested" }],
  async ({ step }) => {
    const refresh = await step.run("update-epss-scores", () => updateEpssScores());
    const versions = await step.run("load-policy-targets", async () =>
      db
        .select({
          organisationId: organisations.id,
          versionId: projectVersions.id,
        })
        .from(projectVersions)
        .innerJoin(projects, eq(projects.id, projectVersions.projectId))
        .innerJoin(organisations, eq(organisations.id, projects.organisationId))
    );
    for (const version of versions) {
      await step.run(`evaluate-policies-${version.versionId}`, () =>
        evaluatePoliciesForVersion(version.organisationId, version.versionId)
      );
    }
    return { ...refresh, policyVersionsEvaluated: versions.length };
  }
);
