import assert from "node:assert/strict";
import { Spec, Validation } from "@cyclonedx/cyclonedx-library";
import { parseSpdx } from "../src/lib/sbom/spdx-parser";
import { normaliseGhsa } from "../src/lib/vuln-sources/ghsa";
import { vexToXml } from "../src/lib/vex/exporter";

const SPDX_JSON = {
  spdxVersion: "SPDX-2.3",
  SPDXID: "SPDXRef-DOCUMENT",
  packages: [
    {
      name: "demo-app",
      SPDXID: "SPDXRef-Package-demo",
      versionInfo: "1.0.0",
      licenseConcluded: "Apache-2.0",
      licenseDeclared: "MIT",
      externalRefs: [
        {
          referenceCategory: "PACKAGE-MANAGER",
          referenceType: "purl",
          referenceLocator: "pkg:npm/demo-app@1.0.0",
        },
      ],
    },
    {
      name: "left-pad",
      SPDXID: "SPDXRef-Package-left-pad",
      versionInfo: "1.3.0",
      licenseDeclared: "WTFPL",
      externalRefs: [
        {
          referenceCategory: "PACKAGE-MANAGER",
          referenceType: "purl",
          referenceLocator: "pkg:npm/left-pad@1.3.0",
        },
      ],
    },
  ],
  relationships: [
    {
      spdxElementId: "SPDXRef-DOCUMENT",
      relationshipType: "DESCRIBES",
      relatedSpdxElement: "SPDXRef-Package-demo",
    },
    {
      spdxElementId: "SPDXRef-Package-demo",
      relationshipType: "DEPENDS_ON",
      relatedSpdxElement: "SPDXRef-Package-left-pad",
    },
  ],
};

async function main() {
  const parsed = parseSpdx(JSON.stringify(SPDX_JSON), "application/spdx+json");
  assert.equal(parsed.format, "spdx");
  assert.equal(parsed.specVersion, "2.3");
  assert.equal(parsed.components.length, 2);
  assert.equal(parsed.rootRef, "SPDXRef-Package-demo");
  assert.deepEqual(parsed.dependencies, [
    { ref: "SPDXRef-Package-demo", dependsOn: ["SPDXRef-Package-left-pad"] },
  ]);
  assert.equal(parsed.components[0].licenseExpression, "Apache-2.0");
  assert.equal(parsed.components[0].licenseId, "Apache-2.0");

  const tagValue = `SPDXVersion: SPDX-2.2
Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-Package-demo
PackageName: demo-app
SPDXID: SPDXRef-Package-demo
PackageVersion: 1.0.0
PackageLicenseDeclared: MIT
ExternalRef: PACKAGE-MANAGER purl pkg:npm/demo-app@1.0.0`;
  const tagParsed = parseSpdx(tagValue, "text/spdx");
  assert.equal(tagParsed.components[0].purl, "pkg:npm/demo-app@1.0.0");

  const ghsa = normaliseGhsa({
    ghsaId: "GHSA-abcd-1234-efgh",
    summary: "Fixture advisory",
    severity: "HIGH",
    cvss: { score: 8.1, vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N" },
    identifiers: [
      { type: "GHSA", value: "GHSA-abcd-1234-efgh" },
      { type: "CVE", value: "CVE-2024-12345" },
    ],
    cwes: { nodes: [{ cweId: "CWE-79" }] },
    references: [{ url: "https://github.com/advisories/GHSA-abcd-1234-efgh" }],
    publishedAt: "2024-01-01T00:00:00Z",
    updatedAt: "2024-01-02T00:00:00Z",
  });
  assert.equal(ghsa.source, "ghsa");
  assert.equal(ghsa.sourceId, "GHSA-abcd-1234-efgh");
  assert.deepEqual(ghsa.aliases, ["CVE-2024-12345"]);
  assert.equal(ghsa.severity, "high");

  const vex = {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    serialNumber: "urn:uuid:00000000-0000-4000-8000-000000000000",
    version: 1,
    metadata: {
      timestamp: "2024-01-01T00:00:00.000Z",
      tools: [{ vendor: "Mallee", name: "mallee", version: "0.1.0" }],
      component: { type: "application", name: "demo-app", version: "1.0.0" },
    },
    vulnerabilities: [
      {
        id: "CVE-2024-12345",
        source: { name: "GHSA" },
        ratings: [{ score: 8.1, severity: "high", method: "CVSSv3", vector: ghsa.cvssVector }],
        analysis: {
          state: "not_affected",
          firstIssued: "2024-01-01T00:00:00.000Z",
          lastUpdated: "2024-01-02T00:00:00.000Z",
        },
        affects: [{ ref: "pkg:npm/demo-app@1.0.0", versions: [{ range: ">=1.0.0 <1.0.1" }] }],
      },
    ],
  };
  const validator = new Validation.JsonValidator(Spec.Version.v1dot5);
  assert.equal(await validator.validate(JSON.stringify(vex)), null);
  assert.match(vexToXml(vex), /<bom xmlns="http:\/\/cyclonedx.org\/schema\/bom\/1.5"/);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
