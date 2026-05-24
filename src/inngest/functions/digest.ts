import { and, eq, gte, sql } from "drizzle-orm";
import { inngest } from "../client";
import { db } from "@/db";
import {
  findings,
  notificationRules,
  organisations,
  policyViolations,
  projectVersions,
  vulnerabilities,
} from "@/db/schema";

/**
 * Daily digest. Summarises new findings and policy violations that have
 * landed in the past 24 hours and emails them to anyone with an email
 * notification rule configured.
 */
export const dailyDigest = inngest.createFunction(
  { id: "daily-digest", name: "Daily digest" },
  [{ cron: "0 7 * * *" }, { event: "mallee/digest.requested" }],
  async ({ step }) => {
    const orgs = await step.run("list-orgs", () =>
      db.select({ id: organisations.id, name: organisations.name }).from(organisations)
    );

    const cutoff = new Date(Date.now() - 24 * 60 * 60 * 1000);

    for (const org of orgs) {
      await step.run(`digest-${org.id}`, async () => {
        const [{ count: newFindings }] = await db
          .select({ count: sql<number>`count(*)::int` })
          .from(findings)
          .where(and(eq(findings.organisationId, org.id), gte(findings.matchedAt, cutoff)));

        const [{ count: newCriticals }] = await db
          .select({ count: sql<number>`count(*)::int` })
          .from(findings)
          .innerJoin(vulnerabilities, eq(vulnerabilities.id, findings.vulnerabilityId))
          .where(
            and(
              eq(findings.organisationId, org.id),
              gte(findings.matchedAt, cutoff),
              eq(vulnerabilities.severity, "critical")
            )
          );

        const [{ count: newViolations }] = await db
          .select({ count: sql<number>`count(*)::int` })
          .from(policyViolations)
          .innerJoin(
            projectVersions,
            eq(projectVersions.id, policyViolations.projectVersionId)
          )
          .where(gte(policyViolations.createdAt, cutoff));

        const emailRules = await db
          .select()
          .from(notificationRules)
          .where(
            and(
              eq(notificationRules.organisationId, org.id),
              eq(notificationRules.isActive, true),
              eq(notificationRules.channel, "email")
            )
          );

        const subject = `[Mallee] Daily digest — ${org.name}`;
        const body =
          `In the past 24 hours:\n` +
          `  New findings: ${newFindings}\n` +
          `  New critical findings: ${newCriticals}\n` +
          `  New policy violations: ${newViolations}\n`;
        for (const rule of emailRules) {
          if (!process.env.RESEND_API_KEY) {
            console.log(`[digest-stub] to=${rule.target} subject=${subject}\n${body}`);
            continue;
          }
          const { Resend } = await import("resend");
          const resend = new Resend(process.env.RESEND_API_KEY);
          await resend.emails.send({
            from: process.env.EMAIL_FROM ?? "Mallee <notifications@mallee.local>",
            to: rule.target,
            subject,
            text: body,
          });
        }
      });
    }
  }
);
