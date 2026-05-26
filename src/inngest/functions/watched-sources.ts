import { and, isNull, lt, or, sql } from "drizzle-orm";
import { inngest } from "../client";
import { db } from "@/db";
import { watchedSources } from "@/db/schema";
import { runWatchedSource } from "@/lib/sbom/generators";

export const refreshWatchedSources = inngest.createFunction(
  { id: "refresh-watched-sources", name: "Refresh watched SBOM sources" },
  [{ cron: "*/30 * * * *" }, { event: "mallee/watched-source.refresh.requested" }],
  async ({ event, step }) => {
    const sources = event.data?.sourceId
      ? [{ id: event.data.sourceId as string }]
      : await db
          .select({ id: watchedSources.id })
          .from(watchedSources)
          .where(
            or(
              isNull(watchedSources.lastRunAt),
              lt(
                watchedSources.lastRunAt,
                sql`now() - (${watchedSources.refreshIntervalMinutes} || ' minutes')::interval`
              )
            )
          );
    const results = [];
    for (const source of sources) {
      results.push(await step.run(`refresh-${source.id}`, () => runWatchedSource(source.id)));
    }
    return { refreshed: results.length };
  }
);
