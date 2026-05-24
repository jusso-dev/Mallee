import {
  pgTable,
  text,
  uuid,
  timestamp,
  boolean,
  jsonb,
  integer,
  doublePrecision,
  uniqueIndex,
  index,
  pgEnum,
  primaryKey,
} from "drizzle-orm/pg-core";
import { relations, sql } from "drizzle-orm";

// ---------------------------------------------------------------------------
// Enums
// ---------------------------------------------------------------------------

export const roleEnum = pgEnum("role", ["admin", "maintainer", "read_only"]);

export const projectClassifierEnum = pgEnum("project_classifier", [
  "application",
  "library",
  "container",
  "firmware",
  "os",
]);

export const sbomFormatEnum = pgEnum("sbom_format", ["cyclonedx", "spdx"]);

export const severityEnum = pgEnum("severity", [
  "none",
  "low",
  "medium",
  "high",
  "critical",
]);

export const vulnSourceEnum = pgEnum("vuln_source", ["osv", "ghsa", "nvd"]);

export const findingStateEnum = pgEnum("finding_state", ["active", "suppressed"]);

export const analysisStateEnum = pgEnum("analysis_state", [
  "exploitable",
  "in_triage",
  "resolved",
  "false_positive",
  "not_affected",
]);

export const analysisJustificationEnum = pgEnum("analysis_justification", [
  "code_not_present",
  "code_not_reachable",
  "requires_configuration",
  "requires_dependency",
  "requires_environment",
  "protected_by_mitigation",
  "protected_at_perimeter",
]);

export const analysisResponseEnum = pgEnum("analysis_response", [
  "can_not_fix",
  "will_not_fix",
  "update",
  "rollback",
  "workaround_available",
]);

export const scopeEnum = pgEnum("scope", ["required", "optional", "dev"]);

export const policyActionEnum = pgEnum("policy_action", ["inform", "warn", "fail"]);

export const violationTypeEnum = pgEnum("violation_type", [
  "security",
  "license",
  "operational",
]);

export const notificationTriggerEnum = pgEnum("notification_trigger", [
  "new_finding",
  "new_critical_finding",
  "policy_violation",
  "sbom_processed",
]);

export const notificationChannelEnum = pgEnum("notification_channel", [
  "email",
  "slack_webhook",
  "generic_webhook",
]);

export const analysisRunTriggerEnum = pgEnum("analysis_run_trigger", [
  "scheduled",
  "manual",
  "upload",
]);

// ---------------------------------------------------------------------------
// Organisations
// ---------------------------------------------------------------------------

export const organisations = pgTable("organisations", {
  id: uuid("id").primaryKey().defaultRandom(),
  name: text("name").notNull(),
  slug: text("slug").notNull().unique(),
  settings: jsonb("settings").notNull().default(sql`'{}'::jsonb`),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
});

// ---------------------------------------------------------------------------
// BetterAuth tables (user, session, account, verification)
// BetterAuth manages these but we mirror the schema so Drizzle can join.
// ---------------------------------------------------------------------------

export const users = pgTable("user", {
  id: text("id").primaryKey(),
  name: text("name").notNull(),
  email: text("email").notNull().unique(),
  emailVerified: boolean("emailVerified").notNull().default(false),
  image: text("image"),
  // Mallee additions
  organisationId: uuid("organisation_id").references(() => organisations.id, {
    onDelete: "set null",
  }),
  role: roleEnum("role").notNull().default("read_only"),
  timezone: text("timezone").notNull().default("UTC"),
  createdAt: timestamp("createdAt").notNull().defaultNow(),
  updatedAt: timestamp("updatedAt").notNull().defaultNow(),
});

export const sessions = pgTable("session", {
  id: text("id").primaryKey(),
  expiresAt: timestamp("expiresAt").notNull(),
  token: text("token").notNull().unique(),
  ipAddress: text("ipAddress"),
  userAgent: text("userAgent"),
  userId: text("userId")
    .notNull()
    .references(() => users.id, { onDelete: "cascade" }),
  createdAt: timestamp("createdAt").notNull().defaultNow(),
  updatedAt: timestamp("updatedAt").notNull().defaultNow(),
});

export const accounts = pgTable("account", {
  id: text("id").primaryKey(),
  accountId: text("accountId").notNull(),
  providerId: text("providerId").notNull(),
  userId: text("userId")
    .notNull()
    .references(() => users.id, { onDelete: "cascade" }),
  accessToken: text("accessToken"),
  refreshToken: text("refreshToken"),
  idToken: text("idToken"),
  accessTokenExpiresAt: timestamp("accessTokenExpiresAt"),
  refreshTokenExpiresAt: timestamp("refreshTokenExpiresAt"),
  scope: text("scope"),
  password: text("password"),
  createdAt: timestamp("createdAt").notNull().defaultNow(),
  updatedAt: timestamp("updatedAt").notNull().defaultNow(),
});

export const verifications = pgTable("verification", {
  id: text("id").primaryKey(),
  identifier: text("identifier").notNull(),
  value: text("value").notNull(),
  expiresAt: timestamp("expiresAt").notNull(),
  createdAt: timestamp("createdAt").notNull().defaultNow(),
  updatedAt: timestamp("updatedAt").notNull().defaultNow(),
});

// ---------------------------------------------------------------------------
// Projects, versions, components, occurrences
// ---------------------------------------------------------------------------

export const projects = pgTable(
  "projects",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    organisationId: uuid("organisation_id")
      .notNull()
      .references(() => organisations.id, { onDelete: "cascade" }),
    name: text("name").notNull(),
    description: text("description"),
    parentId: uuid("parent_id"),
    classifier: projectClassifierEnum("classifier").notNull().default("application"),
    tags: jsonb("tags").notNull().default(sql`'[]'::jsonb`),
    isActive: boolean("is_active").notNull().default(true),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => ({
    orgNameIdx: uniqueIndex("projects_org_name_idx").on(t.organisationId, t.name),
  })
);

export const projectVersions = pgTable(
  "project_versions",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    projectId: uuid("project_id")
      .notNull()
      .references(() => projects.id, { onDelete: "cascade" }),
    version: text("version").notNull(),
    isLatest: boolean("is_latest").notNull().default(false),
    uploadedAt: timestamp("uploaded_at", { withTimezone: true }).notNull().defaultNow(),
    sbomFormat: sbomFormatEnum("sbom_format").notNull().default("cyclonedx"),
    sbomSpecVersion: text("sbom_spec_version"),
    failingPolicy: boolean("failing_policy").notNull().default(false),
  },
  (t) => ({
    projectVersionIdx: uniqueIndex("project_versions_project_version_idx").on(
      t.projectId,
      t.version
    ),
  })
);

export const components = pgTable(
  "components",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    organisationId: uuid("organisation_id")
      .notNull()
      .references(() => organisations.id, { onDelete: "cascade" }),
    name: text("name").notNull(),
    version: text("version").notNull(),
    purl: text("purl"),
    cpe: text("cpe"),
    ecosystem: text("ecosystem"),
    licenseExpression: text("license_expression"),
    licenseId: text("license_id"),
    hashes: jsonb("hashes").notNull().default(sql`'{}'::jsonb`),
    description: text("description"),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => ({
    // A component is uniquely identified by org + name + version + purl.
    // Components are deduplicated globally within an org.
    dedupIdx: uniqueIndex("components_dedup_idx").on(
      t.organisationId,
      t.name,
      t.version,
      t.purl
    ),
    purlIdx: index("components_purl_idx").on(t.purl),
    ecosystemIdx: index("components_ecosystem_idx").on(t.ecosystem),
  })
);

export const componentOccurrences = pgTable(
  "component_occurrences",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    projectVersionId: uuid("project_version_id")
      .notNull()
      .references(() => projectVersions.id, { onDelete: "cascade" }),
    componentId: uuid("component_id")
      .notNull()
      .references(() => components.id, { onDelete: "cascade" }),
    scope: scopeEnum("scope").notNull().default("required"),
    dependencyPath: jsonb("dependency_path").notNull().default(sql`'[]'::jsonb`),
    isDirect: boolean("is_direct").notNull().default(false),
  },
  (t) => ({
    uniq: uniqueIndex("component_occurrences_uniq_idx").on(t.projectVersionId, t.componentId),
    componentIdx: index("component_occurrences_component_idx").on(t.componentId),
  })
);

// ---------------------------------------------------------------------------
// Vulnerabilities, findings, VEX
// ---------------------------------------------------------------------------

export const vulnerabilities = pgTable(
  "vulnerabilities",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    source: vulnSourceEnum("source").notNull(),
    sourceId: text("source_id").notNull(),
    aliases: jsonb("aliases").notNull().default(sql`'[]'::jsonb`),
    title: text("title"),
    description: text("description"),
    cvssVector: text("cvss_vector"),
    cvssScore: doublePrecision("cvss_score"),
    severity: severityEnum("severity").notNull().default("none"),
    epssScore: doublePrecision("epss_score"),
    epssPercentile: doublePrecision("epss_percentile"),
    cwe: jsonb("cwe").notNull().default(sql`'[]'::jsonb`),
    publishedAt: timestamp("published_at", { withTimezone: true }),
    modifiedAt: timestamp("modified_at", { withTimezone: true }),
    // Each affected range describes ecosystem + purl + versions.
    affectedRanges: jsonb("affected_ranges").notNull().default(sql`'[]'::jsonb`),
    references: jsonb("references").notNull().default(sql`'[]'::jsonb`),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => ({
    sourceIdx: uniqueIndex("vulnerabilities_source_idx").on(t.source, t.sourceId),
    severityIdx: index("vulnerabilities_severity_idx").on(t.severity),
  })
);

export const findings = pgTable(
  "findings",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    organisationId: uuid("organisation_id")
      .notNull()
      .references(() => organisations.id, { onDelete: "cascade" }),
    vulnerabilityId: uuid("vulnerability_id")
      .notNull()
      .references(() => vulnerabilities.id, { onDelete: "cascade" }),
    componentId: uuid("component_id")
      .notNull()
      .references(() => components.id, { onDelete: "cascade" }),
    matchedAt: timestamp("matched_at", { withTimezone: true }).notNull().defaultNow(),
    state: findingStateEnum("state").notNull().default("active"),
  },
  (t) => ({
    uniq: uniqueIndex("findings_uniq_idx").on(t.vulnerabilityId, t.componentId),
    orgIdx: index("findings_org_idx").on(t.organisationId),
  })
);

export const findingAnalysis = pgTable(
  "finding_analysis",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    findingId: uuid("finding_id")
      .notNull()
      .references(() => findings.id, { onDelete: "cascade" }),
    projectVersionId: uuid("project_version_id").references(() => projectVersions.id, {
      onDelete: "cascade",
    }),
    state: analysisStateEnum("state").notNull(),
    justification: analysisJustificationEnum("justification"),
    response: analysisResponseEnum("response"),
    detail: text("detail"),
    analystId: text("analyst_id").references(() => users.id, { onDelete: "set null" }),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => ({
    findingIdx: index("finding_analysis_finding_idx").on(t.findingId),
  })
);

// ---------------------------------------------------------------------------
// Policy engine
// ---------------------------------------------------------------------------

export const policies = pgTable("policies", {
  id: uuid("id").primaryKey().defaultRandom(),
  organisationId: uuid("organisation_id")
    .notNull()
    .references(() => organisations.id, { onDelete: "cascade" }),
  name: text("name").notNull(),
  isActive: boolean("is_active").notNull().default(true),
  // Shape: { maxSeverity, maxAgeDays, epssThreshold, disallowedLicenses[],
  //          allowedLicensesOnly[], maxComponentAgeDays }
  conditions: jsonb("conditions").notNull().default(sql`'{}'::jsonb`),
  action: policyActionEnum("action").notNull().default("warn"),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
});

export const policyViolations = pgTable(
  "policy_violations",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    projectVersionId: uuid("project_version_id")
      .notNull()
      .references(() => projectVersions.id, { onDelete: "cascade" }),
    policyId: uuid("policy_id")
      .notNull()
      .references(() => policies.id, { onDelete: "cascade" }),
    componentId: uuid("component_id").references(() => components.id, {
      onDelete: "cascade",
    }),
    violationType: violationTypeEnum("violation_type").notNull(),
    detail: text("detail").notNull(),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => ({
    versionIdx: index("policy_violations_version_idx").on(t.projectVersionId),
  })
);

// ---------------------------------------------------------------------------
// Notifications, tokens, runs
// ---------------------------------------------------------------------------

export const notificationRules = pgTable("notification_rules", {
  id: uuid("id").primaryKey().defaultRandom(),
  organisationId: uuid("organisation_id")
    .notNull()
    .references(() => organisations.id, { onDelete: "cascade" }),
  name: text("name").notNull(),
  trigger: notificationTriggerEnum("trigger").notNull(),
  channel: notificationChannelEnum("channel").notNull(),
  target: text("target").notNull(),
  scopeProjectId: uuid("scope_project_id").references(() => projects.id, {
    onDelete: "cascade",
  }),
  isActive: boolean("is_active").notNull().default(true),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
});

export const apiTokens = pgTable("api_tokens", {
  id: uuid("id").primaryKey().defaultRandom(),
  organisationId: uuid("organisation_id")
    .notNull()
    .references(() => organisations.id, { onDelete: "cascade" }),
  name: text("name").notNull(),
  tokenHash: text("token_hash").notNull().unique(),
  scopes: jsonb("scopes").notNull().default(sql`'[]'::jsonb`),
  createdBy: text("created_by").references(() => users.id, { onDelete: "set null" }),
  lastUsedAt: timestamp("last_used_at", { withTimezone: true }),
  expiresAt: timestamp("expires_at", { withTimezone: true }),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
});

export const analysisRuns = pgTable("analysis_runs", {
  id: uuid("id").primaryKey().defaultRandom(),
  organisationId: uuid("organisation_id")
    .notNull()
    .references(() => organisations.id, { onDelete: "cascade" }),
  startedAt: timestamp("started_at", { withTimezone: true }).notNull().defaultNow(),
  finishedAt: timestamp("finished_at", { withTimezone: true }),
  sourcesChecked: jsonb("sources_checked").notNull().default(sql`'[]'::jsonb`),
  vulnerabilitiesAdded: integer("vulnerabilities_added").notNull().default(0),
  findingsCreated: integer("findings_created").notNull().default(0),
  trigger: analysisRunTriggerEnum("trigger").notNull(),
});

// ---------------------------------------------------------------------------
// Relations
// ---------------------------------------------------------------------------

export const organisationsRelations = relations(organisations, ({ many }) => ({
  users: many(users),
  projects: many(projects),
  components: many(components),
  findings: many(findings),
  policies: many(policies),
  notificationRules: many(notificationRules),
  apiTokens: many(apiTokens),
}));

export const usersRelations = relations(users, ({ one }) => ({
  organisation: one(organisations, {
    fields: [users.organisationId],
    references: [organisations.id],
  }),
}));

export const projectsRelations = relations(projects, ({ one, many }) => ({
  organisation: one(organisations, {
    fields: [projects.organisationId],
    references: [organisations.id],
  }),
  parent: one(projects, {
    fields: [projects.parentId],
    references: [projects.id],
    relationName: "parent",
  }),
  versions: many(projectVersions),
}));

export const projectVersionsRelations = relations(projectVersions, ({ one, many }) => ({
  project: one(projects, {
    fields: [projectVersions.projectId],
    references: [projects.id],
  }),
  occurrences: many(componentOccurrences),
  policyViolations: many(policyViolations),
}));

export const componentsRelations = relations(components, ({ one, many }) => ({
  organisation: one(organisations, {
    fields: [components.organisationId],
    references: [organisations.id],
  }),
  occurrences: many(componentOccurrences),
  findings: many(findings),
}));

export const componentOccurrencesRelations = relations(componentOccurrences, ({ one }) => ({
  projectVersion: one(projectVersions, {
    fields: [componentOccurrences.projectVersionId],
    references: [projectVersions.id],
  }),
  component: one(components, {
    fields: [componentOccurrences.componentId],
    references: [components.id],
  }),
}));

export const findingsRelations = relations(findings, ({ one, many }) => ({
  organisation: one(organisations, {
    fields: [findings.organisationId],
    references: [organisations.id],
  }),
  vulnerability: one(vulnerabilities, {
    fields: [findings.vulnerabilityId],
    references: [vulnerabilities.id],
  }),
  component: one(components, {
    fields: [findings.componentId],
    references: [components.id],
  }),
  analyses: many(findingAnalysis),
}));

export const findingAnalysisRelations = relations(findingAnalysis, ({ one }) => ({
  finding: one(findings, {
    fields: [findingAnalysis.findingId],
    references: [findings.id],
  }),
  projectVersion: one(projectVersions, {
    fields: [findingAnalysis.projectVersionId],
    references: [projectVersions.id],
  }),
  analyst: one(users, {
    fields: [findingAnalysis.analystId],
    references: [users.id],
  }),
}));

export const policiesRelations = relations(policies, ({ one, many }) => ({
  organisation: one(organisations, {
    fields: [policies.organisationId],
    references: [organisations.id],
  }),
  violations: many(policyViolations),
}));

export const policyViolationsRelations = relations(policyViolations, ({ one }) => ({
  projectVersion: one(projectVersions, {
    fields: [policyViolations.projectVersionId],
    references: [projectVersions.id],
  }),
  policy: one(policies, {
    fields: [policyViolations.policyId],
    references: [policies.id],
  }),
  component: one(components, {
    fields: [policyViolations.componentId],
    references: [components.id],
  }),
}));

// Types for use in the rest of the app
export type Organisation = typeof organisations.$inferSelect;
export type Project = typeof projects.$inferSelect;
export type ProjectVersion = typeof projectVersions.$inferSelect;
export type Component = typeof components.$inferSelect;
export type ComponentOccurrence = typeof componentOccurrences.$inferSelect;
export type Vulnerability = typeof vulnerabilities.$inferSelect;
export type Finding = typeof findings.$inferSelect;
export type FindingAnalysis = typeof findingAnalysis.$inferSelect;
export type Policy = typeof policies.$inferSelect;
export type PolicyViolation = typeof policyViolations.$inferSelect;
export type NotificationRule = typeof notificationRules.$inferSelect;
export type ApiToken = typeof apiTokens.$inferSelect;
export type AnalysisRun = typeof analysisRuns.$inferSelect;
export type User = typeof users.$inferSelect;
