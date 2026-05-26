import { and, eq, inArray } from "drizzle-orm";
import { db } from "@/db";
import {
  componentOccurrences,
  components,
  findings,
  findingReachability,
  policies,
  policyViolations,
  projectVersions,
  vulnerabilities,
  type Policy,
} from "@/db/schema";

export type PolicyConditions = {
  maxSeverity?: "low" | "medium" | "high" | "critical";
  maxVulnAgeDays?: number;
  epssThreshold?: number;
  disallowedLicenses?: string[];
  allowedLicensesOnly?: string[];
  maxComponentAgeDays?: number;
  requireReachable?: boolean;
};

const SEVERITY_RANK: Record<string, number> = {
  none: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export type EvaluateResult = {
  versionId: string;
  failingPolicy: boolean;
  violationsCreated: number;
};

export async function evaluatePoliciesForVersion(
  organisationId: string,
  projectVersionId: string
): Promise<EvaluateResult> {
  // Wipe previous violations for this version. Policy state always reflects
  // the current state of the world, not the historical evaluation log.
  await db.delete(policyViolations).where(eq(policyViolations.projectVersionId, projectVersionId));

  const activePolicies = await db
    .select()
    .from(policies)
    .where(and(eq(policies.organisationId, organisationId), eq(policies.isActive, true)));

  if (activePolicies.length === 0) {
    await db
      .update(projectVersions)
      .set({ failingPolicy: false })
      .where(eq(projectVersions.id, projectVersionId));
    return { versionId: projectVersionId, failingPolicy: false, violationsCreated: 0 };
  }

  const occurrences = await db
    .select({
      componentId: components.id,
      name: components.name,
      version: components.version,
      licenseExpression: components.licenseExpression,
      licenseId: components.licenseId,
    })
    .from(componentOccurrences)
    .innerJoin(components, eq(componentOccurrences.componentId, components.id))
    .where(eq(componentOccurrences.projectVersionId, projectVersionId));

  const componentIds = occurrences.map((o) => o.componentId);

  const findingsRows =
    componentIds.length > 0
      ? await db
          .select({
            componentId: findings.componentId,
            severity: vulnerabilities.severity,
            cvssScore: vulnerabilities.cvssScore,
            epssScore: vulnerabilities.epssScore,
            reachable: findingReachability.reachable,
            publishedAt: vulnerabilities.publishedAt,
            vulnSourceId: vulnerabilities.sourceId,
          })
          .from(findings)
          .innerJoin(vulnerabilities, eq(vulnerabilities.id, findings.vulnerabilityId))
          .leftJoin(findingReachability, eq(findingReachability.findingId, findings.id))
          .where(
            and(
              eq(findings.organisationId, organisationId),
              eq(findings.state, "active"),
              inArray(findings.componentId, componentIds)
            )
          )
      : [];

  let violationsCreated = 0;
  let failing = false;

  for (const policy of activePolicies) {
    const cond = (policy.conditions ?? {}) as PolicyConditions;

    // Security checks: severity, vulnerability age, EPSS.
    for (const f of findingsRows) {
      const triggered = matchSecurity(f, cond);
      if (!triggered) continue;
      await db.insert(policyViolations).values({
        projectVersionId,
        policyId: policy.id,
        componentId: f.componentId,
        violationType: "security",
        detail: `${f.vulnSourceId} (${f.severity}) breaches policy "${policy.name}" — ${triggered}`,
      });
      violationsCreated += 1;
      if (policy.action === "fail") failing = true;
    }

    // License checks per component.
    for (const o of occurrences) {
      const triggered = matchLicense(o.licenseId, o.licenseExpression, cond);
      if (!triggered) continue;
      await db.insert(policyViolations).values({
        projectVersionId,
        policyId: policy.id,
        componentId: o.componentId,
        violationType: "license",
        detail: `${o.name}@${o.version} breaches policy "${policy.name}" — ${triggered}`,
      });
      violationsCreated += 1;
      if (policy.action === "fail") failing = true;
    }
  }

  await db
    .update(projectVersions)
    .set({ failingPolicy: failing })
    .where(eq(projectVersions.id, projectVersionId));

  return { versionId: projectVersionId, failingPolicy: failing, violationsCreated };
}

function matchSecurity(
  finding: {
    severity: string;
    cvssScore: number | null;
    epssScore: number | null;
    reachable: boolean | null;
    publishedAt: Date | null;
  },
  cond: PolicyConditions
): string | null {
  if (cond.requireReachable && finding.reachable !== true) {
    return null;
  }
  if (cond.maxSeverity) {
    if (SEVERITY_RANK[finding.severity] > SEVERITY_RANK[cond.maxSeverity]) {
      return `severity ${finding.severity} exceeds max ${cond.maxSeverity}`;
    }
  }
  if (cond.maxVulnAgeDays && finding.publishedAt) {
    const ageDays = (Date.now() - finding.publishedAt.getTime()) / (1000 * 60 * 60 * 24);
    if (ageDays > cond.maxVulnAgeDays) {
      return `vulnerability is ${Math.round(ageDays)} days old`;
    }
  }
  if (cond.epssThreshold != null && finding.epssScore != null) {
    if (finding.epssScore > cond.epssThreshold) {
      return `EPSS ${finding.epssScore.toFixed(3)} exceeds threshold ${cond.epssThreshold}`;
    }
  }
  return null;
}

function matchLicense(
  licenseId: string | null,
  expression: string | null,
  cond: PolicyConditions
): string | null {
  const effective = licenseId ?? expression;
  if (cond.disallowedLicenses?.length) {
    const hit = cond.disallowedLicenses.find(
      (l) => effective && effective.toLowerCase().includes(l.toLowerCase())
    );
    if (hit) return `license ${effective ?? "unknown"} is disallowed (${hit})`;
  }
  if (cond.allowedLicensesOnly?.length) {
    if (!effective) return "no licence declared";
    const allowed = cond.allowedLicensesOnly.some((l) =>
      effective.toLowerCase().includes(l.toLowerCase())
    );
    if (!allowed) return `license ${effective} is not on the allow list`;
  }
  return null;
}

export function describePolicy(p: Policy): string {
  const cond = (p.conditions ?? {}) as PolicyConditions;
  const parts: string[] = [];
  if (cond.maxSeverity) parts.push(`severity ≤ ${cond.maxSeverity}`);
  if (cond.maxVulnAgeDays) parts.push(`vuln age ≤ ${cond.maxVulnAgeDays}d`);
  if (cond.epssThreshold != null) parts.push(`EPSS ≤ ${cond.epssThreshold}`);
  if (cond.requireReachable) parts.push("reachable only");
  if (cond.disallowedLicenses?.length) parts.push(`deny ${cond.disallowedLicenses.join(", ")}`);
  if (cond.allowedLicensesOnly?.length)
    parts.push(`only ${cond.allowedLicensesOnly.join(", ")}`);
  return parts.length ? parts.join(" · ") : "no conditions";
}
