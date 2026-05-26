import assert from "node:assert/strict";
import { fingerprintLayerBinaries, generateOciSbomFromManifest } from "../src/lib/oci";
import { checkRateLimit } from "../src/lib/rate-limit";
import { bumpManifestText, fixedVersionFromRanges } from "../src/lib/remediation/versions";
import { parseSamlMetadata } from "../src/lib/sso/saml";
import { encryptSecret, decryptSecret } from "../src/lib/crypto/secrets";

process.env.MALLEE_ENCRYPTION_KEY = "phase3-test-key";

const ranges = [
  {
    ecosystem: "npm",
    purl: "pkg:npm/lodash@4.17.20",
    events: [
      { type: "introduced" as const, version: "0" },
      { type: "fixed" as const, version: "4.17.21" },
    ],
  },
];

assert.equal(fixedVersionFromRanges(ranges), "4.17.21");
assert.equal(
  bumpManifestText(
    JSON.stringify({ dependencies: { lodash: "^4.17.20" } }),
    "npm",
    "lodash",
    "4.17.21"
  ),
  '{\n  "dependencies": {\n    "lodash": "^4.17.21"\n  }\n}\n'
);

const manifest = {
  layers: [
    {
      digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      size: 123,
      mediaType: "application/vnd.oci.image.layer.v1.tar+gzip",
    },
  ],
};
const sbom = generateOciSbomFromManifest("example/image:1", manifest);
assert.equal(sbom.components.length, 1);
assert.equal(sbom.components[0].ecosystem, "debian");

const binaries = fingerprintLayerBinaries([
  { path: "/usr/bin/openssl-3.0.13", content: "binary" },
  { path: "/usr/bin/unrelated", content: "binary" },
]);
assert.equal(binaries.length, 1);
assert.equal(binaries[0].detectedComponent, "openssl");
assert.equal(binaries[0].detectedVersion, "3.0.13");

const metadata = parseSamlMetadata(`
  <EntityDescriptor>
    <IDPSSODescriptor>
      <KeyDescriptor><KeyInfo><X509Data><X509Certificate>ABC123</X509Certificate></X509Data></KeyInfo></KeyDescriptor>
      <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example/sso" />
    </IDPSSODescriptor>
  </EntityDescriptor>
`);
assert.equal(metadata.ssoUrl, "https://idp.example/sso");
assert.equal(metadata.certificate, "ABC123");

const encrypted = encryptSecret("secret-value");
assert.notEqual(encrypted, "secret-value");
assert.equal(decryptSecret(encrypted), "secret-value");

assert.equal(checkRateLimit("phase3-rate", 2).ok, true);
assert.equal(checkRateLimit("phase3-rate", 2).ok, true);
assert.equal(checkRateLimit("phase3-rate", 2).ok, false);
