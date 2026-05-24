import { Inngest } from "inngest";

export const inngest = new Inngest({
  id: "mallee",
  eventKey: process.env.INNGEST_EVENT_KEY,
});

export type Events = {
  "mallee/sbom.uploaded": {
    data: {
      organisationId: string;
      projectVersionId: string;
      projectId: string;
    };
  };
  "mallee/analysis.requested": {
    data: { organisationId: string; trigger: "manual" };
  };
  "mallee/digest.requested": {
    data: { organisationId: string };
  };
};
