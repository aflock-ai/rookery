package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"example.com/app/ent/entgql"

	"example.com/app/internal/compliance"
)

// ComplianceIntegration represents a tenant's connection to an external
// compliance platform (Vanta today; Drata / Secureframe later). One row per
// (tenant, provider) pair — a tenant re-connecting overwrites the existing row.
//
// Tokens are stored in plaintext columns; production deployments rely on
// PostgreSQL TDE + KMS-managed disk encryption. When we need field-level
// encryption later, the columns become the natural touchpoint.
type ComplianceIntegration struct {
	ent.Schema
}

func (ComplianceIntegration) Mixin() []ent.Mixin {
	return []ent.Mixin{
		TenantMixin{},
		MetaDataMixin{},
	}
}

func (ComplianceIntegration) Fields() []ent.Field {
	return []ent.Field{
		field.Enum("provider").
			Values("VANTA", "DRATA", "SECUREFRAME").
			Comment("External compliance platform identifier. Mirrors the names registered in internal/compliance."),
		field.Enum("grant_type").
			Values("AUTHORIZATION_CODE", "REFRESH_TOKEN", "INSTALL_TOKEN", "CLIENT_CREDENTIALS").
			Default("AUTHORIZATION_CODE").
			Comment("Which OAuth grant produced the current token. INSTALL_TOKEN means a Private app tenant-scoped token; CLIENT_CREDENTIALS means a machine-to-machine grant."),
		field.String("access_token").
			Sensitive().
			Comment("Current bearer token for the provider API. Refreshed by the sync job when near expiry."),
		field.String("refresh_token").
			Optional().
			Nillable().
			Sensitive().
			Comment("Refresh token for the AUTHORIZATION_CODE flow. Empty for INSTALL_TOKEN grants."),
		field.String("install_token_secret").
			Optional().
			Nillable().
			Sensitive().
			Annotations(entgql.Skip()).
			Comment("Secret half of a two-part static credential (e.g. SecureFrame's API secret paired with the API key in access_token). Empty for OAuth-based providers (Vanta) and single-token install grants."),
		field.Time("expires_at").
			Optional().
			Nillable().
			Comment("When the current access_token expires. Zero / nil for INSTALL_TOKEN grants which have no advertised expiry."),
		field.JSON("scopes", []string{}).
			Optional().
			Annotations(entgql.Type("[String!]")).
			Comment("OAuth scopes the provider actually granted for this integration."),
		field.Enum("last_sync_status").
			Values("PENDING", "SUCCEEDED", "FAILED", "PARTIAL").
			Default("PENDING").
			Comment("Outcome of the most recent sync cycle. PARTIAL means some slots succeeded and some failed."),
		field.Time("last_sync_at").
			Optional().
			Nillable().
			Comment("Completion timestamp of the most recent sync cycle.").
			Annotations(entgql.OrderField("LAST_SYNC_AT")),
		field.String("last_sync_error").
			Optional().
			Nillable().
			Comment("Short error message from the most recent sync failure. Cleared on next success."),
		field.JSON("evidence_map", map[compliance.LaneKind]map[string]compliance.CacheEntry{}).
			Optional().
			Annotations(entgql.Skip()).
			Comment("Lane-keyed freshness cache: {documents: {vulnerability-scan: {...}, ...}, resources: {...}, workbook: {...}}. Each entry carries the remote ID, last-push source hash, and timestamps — enabling projection-style freshness gating where unchanged targets are skipped on subsequent syncs."),
		field.Enum("sync_mode").
			Values("AUTO", "REVIEW").
			Default("REVIEW").
			Comment("Push policy. AUTO renders and uploads in one pass; REVIEW stages rendered evidence locally for operator approval before anything reaches the provider. Defaults to REVIEW so a fresh connection never pushes unreviewed evidence."),
		field.Bool("sync_enabled").
			Default(false).
			Comment("Whether the background scheduler syncs this integration. Tenant-configurable from the connectors UI — never an env var. Default false: background sync is opt-in, so both pre-existing AND newly connected integrations stay manual-only until an operator turns the toggle on (and the platform arming switch <PROVIDER>_SYNC_ENABLED is also set)."),
		field.JSON("staged_map", compliance.StagedMap{}).
			Optional().
			Annotations(entgql.Skip()).
			Comment("Lane-keyed staging area for sync_mode=REVIEW: rendered evidence persisted to the blob store awaiting operator approval. Cleared per lane on every re-stage and on approval."),
		field.Int("last_sync_unclassified").
			Default(0).
			Comment("Count of provider tests the embedded classification snapshot has never seen, observed on the most recent sync. Non-zero surfaces a 'mapper refresh needed' alert in the admin UI."),
		field.String("share_token").
			Optional().
			Nillable().
			Sensitive().
			Comment("Optional rotatable token for time-limited auditor share URLs that bypass Judge login. Phase 1.5."),
		field.Bool("revoked").
			Default(false).
			Comment("Soft-delete flag. Set when the user disconnects; preserves history without blocking a fresh connect."),
	}
}

func (ComplianceIntegration) Edges() []ent.Edge {
	return []ent.Edge{
		// SSP the syncer pulls evidence from. Vanta's Documents API has
		// no per-product slot dimension — one upload per evidence
		// request per workspace — so multi-product tenants must pin
		// exactly one SSP as the source. Optional so single-product
		// tenants keep the legacy first-product-wins fallback in
		// ResolvePrimarySSPID.
		edge.To("ssp", SystemSecurityPlan.Type).
			Unique().
			StorageKey(edge.Column("ssp_id")).
			Comment("Source SSP for the syncer. NULL falls back to first-product-wins."),

		// Auditor-rubric eval rows scored against bodies this
		// integration has synced. Out-of-band eval runner inserts
		// rows here; admin UI joins for trend lines.
		edge.To("eval_results", ReportEvalResult.Type).
			Comment("Auditor-rubric eval scores for slots this integration has synced."),
	}
}

func (ComplianceIntegration) Indexes() []ent.Index {
	return []ent.Index{
		// At most one active row per (tenant, provider). Two-column unique
		// index defends against accidental double-connect from a stuck OAuth
		// callback.
		index.Fields("provider").Edges("tenant").Unique(),
	}
}

func (ComplianceIntegration) Annotations() []schema.Annotation {
	return []schema.Annotation{
		entgql.QueryField(),
		entgql.RelayConnection(),
	}
}
