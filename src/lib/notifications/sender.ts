import { and, eq } from "drizzle-orm";
import { db } from "@/db";
import {
  notificationRules,
  type NotificationRule,
} from "@/db/schema";

export type NotificationEvent =
  | {
      type: "new_finding";
      organisationId: string;
      severity: string;
      vulnerabilityId: string;
      vulnerabilitySourceId: string;
      componentName: string;
      componentVersion: string;
      projectId?: string;
    }
  | {
      type: "new_critical_finding";
      organisationId: string;
      vulnerabilityId: string;
      vulnerabilitySourceId: string;
      componentName: string;
      componentVersion: string;
      projectId?: string;
    }
  | {
      type: "policy_violation";
      organisationId: string;
      policyId: string;
      policyName: string;
      detail: string;
      projectId?: string;
    }
  | {
      type: "sbom_processed";
      organisationId: string;
      projectId: string;
      projectName: string;
      versionLabel: string;
      componentCount: number;
    };

export async function dispatchEvent(event: NotificationEvent): Promise<void> {
  const rules = await db
    .select()
    .from(notificationRules)
    .where(
      and(
        eq(notificationRules.organisationId, event.organisationId),
        eq(notificationRules.isActive, true),
        eq(notificationRules.trigger, event.type)
      )
    );

  for (const rule of rules) {
    if (
      rule.scopeProjectId &&
      "projectId" in event &&
      event.projectId &&
      rule.scopeProjectId !== event.projectId
    ) {
      continue;
    }
    await deliver(rule, event);
  }
}

async function deliver(rule: NotificationRule, event: NotificationEvent) {
  const subject = subjectFor(event);
  const body = bodyFor(event);

  if (rule.channel === "email") {
    await sendEmail(rule.target, subject, body);
  } else if (rule.channel === "slack_webhook") {
    await sendSlack(rule.target, subject, body);
  } else if (rule.channel === "generic_webhook") {
    await sendWebhook(rule.target, event);
  }
}

function subjectFor(event: NotificationEvent): string {
  switch (event.type) {
    case "new_finding":
      return `[Mallee] New ${event.severity} finding: ${event.vulnerabilitySourceId}`;
    case "new_critical_finding":
      return `[Mallee] CRITICAL: ${event.vulnerabilitySourceId} affects ${event.componentName}`;
    case "policy_violation":
      return `[Mallee] Policy violation: ${event.policyName}`;
    case "sbom_processed":
      return `[Mallee] SBOM processed: ${event.projectName} ${event.versionLabel}`;
  }
}

function bodyFor(event: NotificationEvent): string {
  switch (event.type) {
    case "new_finding":
      return `New ${event.severity} finding ${event.vulnerabilitySourceId} matched ${event.componentName}@${event.componentVersion}.`;
    case "new_critical_finding":
      return `Critical finding ${event.vulnerabilitySourceId} matched ${event.componentName}@${event.componentVersion}. Triage now.`;
    case "policy_violation":
      return `Policy "${event.policyName}" violated: ${event.detail}`;
    case "sbom_processed":
      return `Processed SBOM for ${event.projectName} ${event.versionLabel}: ${event.componentCount} components.`;
  }
}

async function sendEmail(to: string, subject: string, body: string) {
  if (!process.env.RESEND_API_KEY) {
    console.log(`[email-stub] to=${to} subject=${subject}\n${body}`);
    return;
  }
  // Resend is lazy-loaded so the worker process does not need it in dev mode.
  const { Resend } = await import("resend");
  const resend = new Resend(process.env.RESEND_API_KEY);
  await resend.emails.send({
    from: process.env.EMAIL_FROM ?? "Mallee <notifications@mallee.local>",
    to,
    subject,
    text: body,
  });
}

async function sendSlack(webhookUrl: string, subject: string, body: string) {
  await fetch(webhookUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ text: `*${subject}*\n${body}` }),
  });
}

async function sendWebhook(url: string, event: NotificationEvent) {
  await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(event),
  });
}
