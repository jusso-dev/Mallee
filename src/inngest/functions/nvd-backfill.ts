import { inngest } from "../client";
import { backfillNvdEnrichment } from "@/lib/vuln-sources/nvd-backfill";

export const nvdBackfill = inngest.createFunction(
  { id: "nvd-backfill", name: "Backfill NVD CVSS enrichment" },
  { event: "mallee/nvd.backfill.requested" },
  async ({ step }) => {
    return step.run("backfill-nvd-enrichment", () => backfillNvdEnrichment());
  }
);
