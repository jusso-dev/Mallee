# Mallee

Software bill of materials tracking and continuous vulnerability monitoring.
Open source, self-hosted.

> Know what you ship, and what just broke.

Mallee ingests CycloneDX SBOMs, keeps a live inventory of every component
across every project and release, and tells you when a new vulnerability lands
on something you ship. The shape mirrors OWASP Dependency-Track, but the
interface is modern and the deployment is a single app plus Postgres.

The name comes from the mallee eucalypt. A mallee grows many stems from one
underground lignotuber. Many components, one root system. That is a dependency
graph.

## What is in the box (phase 1 MVP)

- Authentication and per-organisation isolation via BetterAuth (admin,
  maintainer, read_only roles).
- CycloneDX 1.4 / 1.5 SBOM ingestion in JSON or XML, both via API and a
  drag-and-drop web upload.
- Project, version, component and occurrence inventory with a version
  comparison view.
- OSV.dev as the primary vulnerability source. Sources sit behind an
  interface so new ones drop in cleanly.
- A continuous analysis job re-matches the inventory whenever vulnerability
  data refreshes, so old releases surface new findings without re-upload.
- Finding detail with the CycloneDX VEX vocabulary for analyst verdicts.
  VEX export per project version.
- A policy engine covering security severity, vulnerability age, EPSS, and
  license allow / deny lists. Failing a `fail` policy marks the version
  failing so CI can break the build.
- Notification rules by email, Slack webhook, or generic webhook, plus a
  daily digest.
- Portfolio dashboard with severity roll-ups and most-used components.
- REST API v1 secured by scoped API tokens.
- Docker Compose deployment.

## Getting started

```bash
cp .env.example .env
# Set BETTER_AUTH_SECRET to a long random string.

docker compose up -d
# The container runs migrations on startup and serves on :3000.

# In a separate shell, seed a demo organisation, policies, and a sample SBOM.
docker compose exec app node scripts/seed.js
```

Then browse http://localhost:3000 and sign up for an account.

### Local development

```bash
npm install
docker compose up -d postgres

# Run migrations
npm run db:migrate

# Optional: seed sample data
npm run seed

npm run dev
```

The OSV.dev integration calls out to the public API. If you are offline
during analysis the run will record zero findings and proceed quietly. The
smoke test does not depend on the network.

### Smoke test

```bash
npm run smoke
```

The smoke test creates an isolated organisation, parses a CycloneDX SBOM,
ingests it, runs the policy engine, inserts a synthetic finding, exports a
VEX document, and cleans itself up.

## API quickstart

```bash
# Create a token in the UI under Settings > Tokens, then:

curl -X POST http://localhost:3000/api/v1/bom \
  -H "Authorization: Bearer mtk_..." \
  -F projectName=my-service \
  -F projectVersion=1.4.0 \
  -F bom=@sbom.cdx.json

# Read the policy status (CI uses this to break the build).
curl -H "Authorization: Bearer mtk_..." \
  http://localhost:3000/api/v1/policy-status/<projectVersionId>

# Export VEX for a project version.
curl -H "Authorization: Bearer mtk_..." \
  http://localhost:3000/api/v1/vex/<projectVersionId>
```

## Architecture

- `src/db/schema.ts` is the canonical data model.
- `src/lib/sbom/` parses CycloneDX and turns it into components and
  occurrences.
- `src/lib/vuln-sources/` is the source interface and adapters. Add a new
  module here and register it in `registry.ts`.
- `src/lib/analysis/matcher.ts` runs the continuous analysis pass.
- `src/lib/policy/evaluator.ts` evaluates policies and writes violations.
- `src/lib/vex/exporter.ts` writes a CycloneDX VEX document.
- `src/inngest/functions/` defines the background jobs:
  `process-sbom`, `continuous-analysis`, and `daily-digest`.
- `src/app/(app)/` houses the authenticated UI; `src/app/api/v1/` houses the
  external API.

## What is explicitly out of scope for phase 1

SPDX import, repository or registry scanning, container layer analysis,
reachability or call graph analysis, SSO/SAML, auto-PR bumping, and a public
vulnerability search portal. See the GitHub roadmap issues for phase 2 and 3.

## Conventions

- Australian spelling in code, copy, and docs.
- No em dashes.
- Components, vulnerabilities, and findings are deduplicated globally within
  an org. Never store the same component twice.
- A new SBOM always creates a new project version. Uploads never overwrite
  history.
- Times stored in UTC, displayed in the user's timezone.
