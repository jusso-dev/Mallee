import { inngest } from "../client";
import { db } from "@/db";
import { organisations } from "@/db/schema";
import { runAnalysis } from "@/lib/analysis/matcher";

/**
 * Continuous analysis. This re-runs the matcher against the entire
 * component inventory, so a release uploaded months ago will surface a
 * new finding the day a relevant CVE is published.
 */
export const continuousAnalysis = inngest.createFunction(
  { id: "continuous-analysis", name: "Continuous vulnerability analysis" },
  [{ cron: `*/${process.env.ANALYSIS_INTERVAL_MINUTES ?? "60"} * * * *` }, { event: "mallee/analysis.requested" }],
  async ({ step, event }) => {
    const orgs =
      event?.data?.organisationId
        ? [{ id: event.data.organisationId as string }]
        : await db.select({ id: organisations.id }).from(organisations);

    const results = [];
    for (const org of orgs) {
      const res = await step.run(`analyse-${org.id}`, () =>
        runAnalysis({
          organisationId: org.id,
          trigger: event?.data?.trigger ?? "scheduled",
        })
      );
      results.push(res);
    }
    return { runs: results };
  }
);
