import "dotenv/config";
import { eq } from "drizzle-orm";
import { db } from "../src/db";
import {
  apiTokens,
  notificationRules,
  organisations,
  policies,
  users,
} from "../src/db/schema";
import { generateToken } from "../src/lib/api/tokens";
import { ingestSbom } from "../src/lib/sbom/ingest";
import { analyseProjectVersion } from "../src/lib/analysis/matcher";
import { evaluatePoliciesForVersion } from "../src/lib/policy/evaluator";

const SAMPLE_SBOM = {
  bomFormat: "CycloneDX",
  specVersion: "1.5",
  serialNumber: "urn:uuid:demo-bom",
  version: 1,
  metadata: {
    timestamp: new Date().toISOString(),
    component: {
      "bom-ref": "pkg:demo/app@1.0.0",
      type: "application",
      name: "demo-app",
      version: "1.0.0",
    },
  },
  components: [
    {
      "bom-ref": "pkg:npm/lodash@4.17.20",
      type: "library",
      name: "lodash",
      version: "4.17.20",
      purl: "pkg:npm/lodash@4.17.20",
      licenses: [{ license: { id: "MIT" } }],
    },
    {
      "bom-ref": "pkg:npm/express@4.16.0",
      type: "library",
      name: "express",
      version: "4.16.0",
      purl: "pkg:npm/express@4.16.0",
      licenses: [{ license: { id: "MIT" } }],
    },
    {
      "bom-ref": "pkg:pypi/flask@1.0",
      type: "library",
      name: "flask",
      version: "1.0",
      purl: "pkg:pypi/flask@1.0",
      licenses: [{ license: { id: "BSD-3-Clause" } }],
    },
    {
      "bom-ref": "pkg:npm/left-pad@1.3.0",
      type: "library",
      name: "left-pad",
      version: "1.3.0",
      purl: "pkg:npm/left-pad@1.3.0",
      licenses: [{ license: { id: "MIT" } }],
    },
  ],
  dependencies: [
    {
      ref: "pkg:demo/app@1.0.0",
      dependsOn: [
        "pkg:npm/lodash@4.17.20",
        "pkg:npm/express@4.16.0",
        "pkg:pypi/flask@1.0",
      ],
    },
    {
      ref: "pkg:npm/express@4.16.0",
      dependsOn: ["pkg:npm/left-pad@1.3.0"],
    },
  ],
};

async function main() {
  console.log("Seeding Mallee with a demo organisation and SBOM…");

  const slug = "demo";
  let [org] = await db.select().from(organisations).where(eq(organisations.slug, slug));
  if (!org) {
    [org] = await db
      .insert(organisations)
      .values({ name: "Demo Organisation", slug })
      .returning();
    console.log("Created organisation:", org.name);
  }

  // Create or update a placeholder admin user so foreign keys resolve.
  const userId = "seed-user";
  await db
    .insert(users)
    .values({
      id: userId,
      name: "Seed Admin",
      email: "admin@demo.local",
      emailVerified: true,
      organisationId: org.id,
      role: "admin",
    })
    .onConflictDoNothing();

  // Default deny-the-worst-licenses policy.
  await db
    .insert(policies)
    .values({
      organisationId: org.id,
      name: "Block known copyleft",
      conditions: { disallowedLicenses: ["GPL-3.0", "AGPL-3.0"] },
      action: "warn",
    })
    .onConflictDoNothing();

  await db
    .insert(policies)
    .values({
      organisationId: org.id,
      name: "Fail on criticals",
      conditions: { maxSeverity: "high" },
      action: "fail",
    })
    .onConflictDoNothing();

  await db
    .insert(notificationRules)
    .values({
      organisationId: org.id,
      name: "Email criticals to security",
      trigger: "new_critical_finding",
      channel: "email",
      target: "security@demo.local",
    })
    .onConflictDoNothing();

  // Issue an API token so a user can curl the API right away.
  const { plain, hash } = generateToken();
  await db.insert(apiTokens).values({
    organisationId: org.id,
    name: "seed-token",
    tokenHash: hash,
    scopes: ["bom:write", "project:read", "finding:read"],
    createdBy: userId,
  });
  console.log("Seeded API token:", plain);

  const ingest = await ingestSbom({
    organisationId: org.id,
    projectName: "demo-app",
    projectVersion: "1.0.0",
    sbomBody: JSON.stringify(SAMPLE_SBOM),
    contentType: "application/json",
  });
  console.log(
    `Ingested SBOM: ${ingest.componentsCreated} new, ${ingest.componentsReused} reused.`
  );

  console.log("Running analysis (this calls OSV; will skip silently offline)…");
  const analysis = await analyseProjectVersion(org.id, ingest.projectVersionId);
  console.log(
    `Analysis run ${analysis.runId}: ${analysis.componentsChecked} components, ${analysis.findingsCreated} findings, ${analysis.vulnerabilitiesAdded} vulnerabilities added.`
  );

  const policy = await evaluatePoliciesForVersion(org.id, ingest.projectVersionId);
  console.log(
    `Policy evaluation: ${policy.violationsCreated} violation(s), failing=${policy.failingPolicy}.`
  );

  console.log("Seed complete.");
  process.exit(0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
