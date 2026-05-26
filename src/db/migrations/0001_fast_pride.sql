CREATE TYPE "public"."git_provider" AS ENUM('github');--> statement-breakpoint
CREATE TYPE "public"."remediation_pr_state" AS ENUM('planned', 'open', 'merged', 'closed', 'failed');--> statement-breakpoint
CREATE TYPE "public"."watched_source_kind" AS ENUM('git', 'oci');--> statement-breakpoint
CREATE TYPE "public"."watched_source_status" AS ENUM('pending', 'success', 'failed');--> statement-breakpoint
CREATE TABLE "finding_reachability" (
	"finding_id" uuid NOT NULL,
	"project_version_id" uuid NOT NULL,
	"reachable" boolean NOT NULL,
	"entrypoint" text,
	"evidence_json" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "finding_reachability_finding_id_project_version_id_pk" PRIMARY KEY("finding_id","project_version_id")
);
--> statement-breakpoint
CREATE TABLE "finding_remediation_prs" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"finding_id" uuid NOT NULL,
	"project_repository_id" uuid,
	"state" "remediation_pr_state" DEFAULT 'planned' NOT NULL,
	"url" text,
	"branch_name" text,
	"ecosystem" text NOT NULL,
	"from_version" text,
	"to_version" text,
	"error" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "git_provider_installations" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"organisation_id" uuid NOT NULL,
	"provider" "git_provider" DEFAULT 'github' NOT NULL,
	"installation_id" text NOT NULL,
	"account_login" text NOT NULL,
	"access_token_encrypted" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "image_layer_binaries" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"image_layer_id" uuid NOT NULL,
	"component_occurrence_id" uuid,
	"path" text NOT NULL,
	"sha256" text NOT NULL,
	"detected_component" text NOT NULL,
	"detected_version" text,
	"evidence" jsonb DEFAULT '{}'::jsonb NOT NULL
);
--> statement-breakpoint
CREATE TABLE "image_layers" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"project_version_id" uuid,
	"image_ref" text NOT NULL,
	"digest" text NOT NULL,
	"media_type" text,
	"size_bytes" integer,
	"reused_count" integer DEFAULT 1 NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "project_repositories" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"project_id" uuid NOT NULL,
	"installation_id" uuid,
	"provider" "git_provider" DEFAULT 'github' NOT NULL,
	"owner" text NOT NULL,
	"repo" text NOT NULL,
	"default_branch" text DEFAULT 'main' NOT NULL,
	"manifest_path" text,
	"ecosystem" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "saml_providers" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"organisation_id" uuid NOT NULL,
	"name" text NOT NULL,
	"metadata_xml" text NOT NULL,
	"sso_url" text NOT NULL,
	"certificate" text NOT NULL,
	"default_role" "role" DEFAULT 'read_only' NOT NULL,
	"group_role_map" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"is_active" boolean DEFAULT true NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "sso_providers" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"organisation_id" uuid NOT NULL,
	"name" text NOT NULL,
	"discovery_url" text NOT NULL,
	"client_id" text NOT NULL,
	"client_secret_encrypted" text NOT NULL,
	"email_domain" text,
	"default_role" "role" DEFAULT 'read_only' NOT NULL,
	"group_role_map" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"is_active" boolean DEFAULT true NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "watched_sources" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"project_id" uuid NOT NULL,
	"kind" "watched_source_kind" NOT NULL,
	"url" text NOT NULL,
	"credentials_encrypted" text,
	"refresh_interval_minutes" integer DEFAULT 1440 NOT NULL,
	"last_run_at" timestamp with time zone,
	"last_status" "watched_source_status" DEFAULT 'pending' NOT NULL,
	"last_error" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "finding_reachability" ADD CONSTRAINT "finding_reachability_finding_id_findings_id_fk" FOREIGN KEY ("finding_id") REFERENCES "public"."findings"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "finding_reachability" ADD CONSTRAINT "finding_reachability_project_version_id_project_versions_id_fk" FOREIGN KEY ("project_version_id") REFERENCES "public"."project_versions"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "finding_remediation_prs" ADD CONSTRAINT "finding_remediation_prs_finding_id_findings_id_fk" FOREIGN KEY ("finding_id") REFERENCES "public"."findings"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "finding_remediation_prs" ADD CONSTRAINT "finding_remediation_prs_project_repository_id_project_repositories_id_fk" FOREIGN KEY ("project_repository_id") REFERENCES "public"."project_repositories"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "git_provider_installations" ADD CONSTRAINT "git_provider_installations_organisation_id_organisations_id_fk" FOREIGN KEY ("organisation_id") REFERENCES "public"."organisations"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "image_layer_binaries" ADD CONSTRAINT "image_layer_binaries_image_layer_id_image_layers_id_fk" FOREIGN KEY ("image_layer_id") REFERENCES "public"."image_layers"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "image_layer_binaries" ADD CONSTRAINT "image_layer_binaries_component_occurrence_id_component_occurrences_id_fk" FOREIGN KEY ("component_occurrence_id") REFERENCES "public"."component_occurrences"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "image_layers" ADD CONSTRAINT "image_layers_project_version_id_project_versions_id_fk" FOREIGN KEY ("project_version_id") REFERENCES "public"."project_versions"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "project_repositories" ADD CONSTRAINT "project_repositories_project_id_projects_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."projects"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "project_repositories" ADD CONSTRAINT "project_repositories_installation_id_git_provider_installations_id_fk" FOREIGN KEY ("installation_id") REFERENCES "public"."git_provider_installations"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "saml_providers" ADD CONSTRAINT "saml_providers_organisation_id_organisations_id_fk" FOREIGN KEY ("organisation_id") REFERENCES "public"."organisations"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "sso_providers" ADD CONSTRAINT "sso_providers_organisation_id_organisations_id_fk" FOREIGN KEY ("organisation_id") REFERENCES "public"."organisations"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "watched_sources" ADD CONSTRAINT "watched_sources_project_id_projects_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."projects"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "finding_reachability_reachable_idx" ON "finding_reachability" USING btree ("reachable");--> statement-breakpoint
CREATE INDEX "finding_remediation_prs_finding_idx" ON "finding_remediation_prs" USING btree ("finding_id");--> statement-breakpoint
CREATE UNIQUE INDEX "git_provider_installations_org_provider_idx" ON "git_provider_installations" USING btree ("organisation_id","provider","installation_id");--> statement-breakpoint
CREATE INDEX "image_layer_binaries_layer_idx" ON "image_layer_binaries" USING btree ("image_layer_id");--> statement-breakpoint
CREATE UNIQUE INDEX "image_layers_digest_idx" ON "image_layers" USING btree ("digest");--> statement-breakpoint
CREATE INDEX "image_layers_version_idx" ON "image_layers" USING btree ("project_version_id");--> statement-breakpoint
CREATE INDEX "project_repositories_project_idx" ON "project_repositories" USING btree ("project_id");--> statement-breakpoint
CREATE INDEX "saml_providers_org_idx" ON "saml_providers" USING btree ("organisation_id");--> statement-breakpoint
CREATE INDEX "sso_providers_org_idx" ON "sso_providers" USING btree ("organisation_id");--> statement-breakpoint
CREATE INDEX "watched_sources_project_idx" ON "watched_sources" USING btree ("project_id");