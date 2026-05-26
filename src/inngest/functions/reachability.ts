import { inngest } from "../client";
import { analyseSourceReachability } from "@/lib/reachability/analyzer";

export const reachabilityAnalysis = inngest.createFunction(
  { id: "reachability-analysis", name: "Reachability analysis" },
  { event: "mallee/reachability.requested" },
  async ({ event, step }) => {
    const projectVersionId = event.data.projectVersionId as string;
    const sourcePath = event.data.sourcePath as string;
    return step.run("analyse-source-reachability", () =>
      analyseSourceReachability(projectVersionId, sourcePath)
    );
  }
);
