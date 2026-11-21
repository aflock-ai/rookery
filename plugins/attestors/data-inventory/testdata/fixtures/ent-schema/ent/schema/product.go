package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"example.com/app/ent/entgql"

	"example.com/app/ent/generated/hook"
	"example.com/app/ent/schema/annotation"
)

type Product struct {
	ent.Schema
}

func (Product) Mixin() []ent.Mixin {
	return []ent.Mixin{
		TenantMixin{},
		MetaDataMixin{},
		ActiveMixin{},
	}
}

func (Product) Fields() []ent.Field {
	return []ent.Field{
		field.String("name").
			NotEmpty().
			Comment("Name of the product"),
		field.String("description").
			Optional().
			Comment("Description of the product"),
	}
}

func (Product) Edges() []ent.Edge {
	return []ent.Edge{
		edge.To("product_repositories", ProductRepository.Type),
		edge.From("policy_bindings", PolicyBinding.Type).Ref("product"),
		edge.To("oscal_profiles", OscalProfile.Type).
			Comment("OSCAL profiles (baselines) associated with this product"),
		// TODO: we may be able to remove the reports edge and instead traverse through evidences
		edge.To("product_reports", ProductReport.Type),
		// TODO: we may be able to remove the diagrams edge and instead traverse through evidences
		edge.To("product_diagrams", ProductDiagram.Type),
		edge.To("evidences", Evidence.Type),
		edge.To("workflow_usages", WorkflowUsage.Type).
			Comment("Workflow executions associated with this product"),
		edge.To("system_security_plans", SystemSecurityPlan.Type).
			Annotations(entgql.RelayConnection()).
			Comment("System Security Plans generated for this product"),
		edge.To("compliance_documents", ComplianceDocument.Type).
			Annotations(entgql.RelayConnection()).
			Comment("Compliance documents uploaded for this product"),
		edge.To("agent_action_reviews", AgentActionReview.Type).
			Annotations(entgql.RelayConnection()).
			Comment("AI agent After Action Reviews for this product"),
		edge.From("chat_sessions", ChatSession.Type).
			Ref("products").
			Comment("Chat sessions that have referenced this product via page context"),
		edge.From("custom_reports", CustomReport.Type).
			Ref("products").
			Comment("Custom reports bound to this product. Tenant equality between the report and the product is enforced at the application layer, not the schema."),
		edge.From("pr_impact_reports", PRImpactReport.Type).
			Ref("products").
			Immutable().
			Annotations(entgql.Skip(entgql.SkipAll)).
			Comment("Immutable pull request impact reports evaluated for this product"),
	}
}

func (Product) Hooks() []ent.Hook {
	return []ent.Hook{
		hook.On(managedPushgateProductBindingsGuard, ent.OpCreate|ent.OpUpdateOne|ent.OpUpdate),
		hook.On(productUnlinkGuard, ent.OpUpdateOne|ent.OpUpdate),
		hook.On(productDeleteGuard, ent.OpDeleteOne|ent.OpDelete),
	}
}

func (Product) Annotations() []schema.Annotation {
	return []schema.Annotation{
		entgql.QueryField(), entgql.RelayConnection(),
		entgql.Mutations(entgql.MutationCreate(), entgql.MutationUpdate()),
		// Direct tenant edge (via TenantMixin) but with team-visibility
		// filtering — PRIVATE-team products are hidden from org members
		// who aren't on the team. Empty edges = use the schema's own
		// HasTenantWith.
		annotation.TenantPath{Edges: nil},
	}
}
