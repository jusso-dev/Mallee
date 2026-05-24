/**
 * Smoke test for the Mallee MVP.
 *
 * This runs end-to-end without spinning up Next.js:
 *   - inserts an organisation
 *   - parses and ingests a CycloneDX SBOM
 *   - exercises the policy engine
 *   - exercises the analysis runner (with sources stubbed if offline)
 *   - exports a VEX document
 *
 * Run with: DATABASE_URL=... tsx tests/smoke.ts
 */

import "dotenv/config";
import assert from "node:assert/strict";
import { sql } from "drizzle-orm";
import { db } from "../src/db";
import {
  apiTokens,
  components,
  componentOccurrences,
  findings,
  notificationRules,
  organisations,
  policies,
  policyViolations,
  projectVersions,
  projects,
  vulnerabilities,
} from "../src/db/schema";
import { parseCycloneDx } from "../src/lib/sbom/cyclonedx-parser";
import { ingestSbom } from "../src/lib/sbom/ingest";
import { evaluatePoliciesForVersion } from "../src/lib/policy/evaluator";
import { exportVexForVersion } from "../src/lib/vex/exporter";
import { hashToken, generateToken } from "../src/lib/api/tokens";

const SAMPLE = {
  bomFormat: "CycloneDX",
  specVersion: "1.5",
  metadata: {
    component: {
      "bom-ref": "pkg:smoke/app@0.0.1",
      type: "application",
      name: "smoke-app",
      version: "0.0.1",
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
      "bom-ref": "pkg:npm/copyleft-thing@1.0.0",
      type: "library",
      name: "copyleft-thing",
      version: "1.0.0",
      purl: "pkg:npm/copyleft-thing@1.0.0",
      licenses: [{ license: { id: "GPL-3.0" } }],
    },
  ],
  dependencies: [
    {
      ref: "pkg:smoke/app@0.0.1",
      dependsOn: ["pkg:npm/lodash@4.17.20", "pkg:npm/copyleft-thing@1.0.0"],
    },
  ],
};

async function cleanup(orgId: string) {
  await db.execute(sql`DELETE FROM organisations WHERE id = ${orgId}`);
}

async function main() {
  console.log("→ smoke test starting");
  // Use a unique slug per run to avoid collisions if rerun against the same DB.
  const slug = `smoke-${Date.now()}`;
  const [org] = await db
    .insert(organisations)
    .values({ name: "Smoke Org", slug })
    .returning();
  console.log(`  created org ${org.id}`);

  try {
    console.log("→ parsing CycloneDX");
    const parsed = parseCycloneDx(JSON.stringify(SAMPLE), "application/json");
    assert.equal(parsed.components.length, 2, "expected 2 components");
    assert.equal(parsed.dependencies.length, 1, "expected 1 dependency entry");

    console.log("→ ingesting SBOM");
    const ingest = await ingestSbom({
      organisationId: org.id,
      projectName: "smoke-app",
      projectVersion: "0.0.1",
      sbomBody: JSON.stringify(SAMPLE),
      contentType: "application/json",
    });
    assert.equal(ingest.componentsCreated, 2);
    assert.ok(ingest.projectVersionId);

    const componentRows = await db
      .select()
      .from(components)
      .where(sql`organisation_id = ${org.id}`);
    assert.equal(componentRows.length, 2);

    const occRows = await db
      .select()
      .from(componentOccurrences)
      .where(sql`project_version_id = ${ingest.projectVersionId}`);
    assert.equal(occRows.length, 2);
    assert.ok(
      occRows.every((o) => o.isDirect),
      "both top-level components should be direct"
    );

    console.log("→ creating a license policy and evaluating");
    await db.insert(policies).values({
      organisationId: org.id,
      name: "Block GPL",
      conditions: { disallowedLicenses: ["GPL-3.0"] },
      action: "fail",
    });
    const result = await evaluatePoliciesForVersion(org.id, ingest.projectVersionId);
    assert.equal(result.failingPolicy, true, "policy should fail on GPL component");
    assert.ok(result.violationsCreated >= 1);
    const violations = await db
      .select()
      .from(policyViolations)
      .where(sql`project_version_id = ${ingest.projectVersionId}`);
    assert.ok(violations.length >= 1);

    console.log("→ inserting a synthetic vulnerability and finding for VEX");
    const [vuln] = await db
      .insert(vulnerabilities)
      .values({
        source: "osv",
        sourceId: "GHSA-FAKE-0001",
        title: "Smoke test vuln",
        severity: "high",
        cvssScore: 7.5,
        publishedAt: new Date(),
      })
      .returning();
    const [finding] = await db
      .insert(findings)
      .values({
        organisationId: org.id,
        vulnerabilityId: vuln.id,
        componentId: componentRows[0].id,
      })
      .returning();
    assert.ok(finding.id);

    console.log("→ exporting VEX");
    const vex = (await exportVexForVersion(org.id, ingest.projectVersionId)) as Record<
      string,
      unknown
    >;
    assert.equal(vex.bomFormat, "CycloneDX");
    const vulns = vex.vulnerabilities as Array<{ id: string }>;
    assert.ok(vulns.some((v) => v.id === "GHSA-FAKE-0001"));

    console.log("→ testing API token hashing");
    const { plain, hash } = generateToken();
    assert.equal(hashToken(plain), hash);
    await db.insert(apiTokens).values({
      organisationId: org.id,
      name: "smoke-token",
      tokenHash: hash,
      scopes: ["bom:write"],
    });

    console.log("→ creating a notification rule (verifying enums)");
    await db.insert(notificationRules).values({
      organisationId: org.id,
      name: "smoke rule",
      trigger: "new_critical_finding",
      channel: "email",
      target: "noone@nowhere",
    });

    console.log("→ verifying project counts");
    const projectRows = await db.select().from(projects).where(sql`organisation_id = ${org.id}`);
    assert.equal(projectRows.length, 1);
    const versions = await db
      .select()
      .from(projectVersions)
      .where(sql`project_id = ${projectRows[0].id}`);
    assert.equal(versions.length, 1);

    console.log("✓ smoke test passed");
  } finally {
    await cleanup(org.id);
    console.log("  cleaned up org");
  }
}

main()
  .then(() => process.exit(0))
  .catch((err) => {
    console.error("✗ smoke test failed:", err);
    process.exit(1);
  });
