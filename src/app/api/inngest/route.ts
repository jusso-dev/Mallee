import { serve } from "inngest/next";
import { inngest } from "@/inngest/client";
import * as fns from "@/inngest/functions";

export const { GET, POST, PUT } = serve({
  client: inngest,
  functions: [
    fns.processSbom,
    fns.continuousAnalysis,
    fns.dailyDigest,
    fns.epssRefresh,
    fns.nvdBackfill,
    fns.refreshWatchedSources,
    fns.reachabilityAnalysis,
  ],
});
