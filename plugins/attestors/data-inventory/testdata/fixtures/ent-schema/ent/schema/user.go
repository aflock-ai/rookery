package schema

import (
	"fmt"
	"regexp"
	"strings"

	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/privacy"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"example.com/app/ent/entgql"
	"example.com/app/rule"
	"github.com/google/uuid"
)

type User struct {
	ent.Schema
}

func (User) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).
			Default(uuid.New),
		field.String("identity_id").Unique().NotEmpty(),
		field.String("email").Default(""),
		field.String("name").Default(""),
		field.String("github_login").
			Default("").
			MaxLen(39).
			Match(regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?$|^$`)).
			Validate(func(s string) error {
				if s != "" && strings.Contains(s, "--") {
					return fmt.Errorf("github_login must not contain consecutive hyphens")
				}
				return nil
			}).
			Comment("GitHub username captured from OAuth login, used for avatar display"),
		field.String("title").Default(""),
		field.Time("created_at"),
		field.Time("updated_at"),
		field.Time("deactivated_at").
			Optional().
			Nillable().
			Comment("When set, user is deactivated and cannot access the platform"),
		field.String("deactivation_reason").
			Optional().
			Nillable().
			Comment("Reason for account deactivation, shown to the user"),
		field.String("deactivation_internal_reason").
			Optional().
			Nillable().
			Comment("Internal reason for deactivation, only visible to admins"),
	}
}

func (User) Edges() []ent.Edge {
	return []ent.Edge{
		edge.To("policy_definitions", PolicyDefinition.Type),
		edge.To("policy_releases", PolicyRelease.Type),
		edge.To("policy_bindings", PolicyBinding.Type),
		// Membership is written only through the role-checked membership
		// mutations (#9896): a Through edge inserts its join rows past
		// TenantMembership's own policy, so it is kept out of the GraphQL
		// inputs (jade check membership-edges) and refused by the User policy.
		edge.From("tenant", Tenant.Type).
			Ref("users").
			Through("memberships", TenantMembership.Type).
			Annotations(entgql.Skip(entgql.SkipMutationCreateInput, entgql.SkipMutationUpdateInput)),
		edge.To("preferences", UserPreference.Type).
			// ON DELETE CASCADE: preferences are user-owned settings with no
			// historical value once the user is gone. Prevents orphan FK rows
			// (issue #4949). The annotation must live on this edge.To side
			// because the FK is materialized from the User→UserPreference
			// direction; placing it on UserPreference's edge.From is ignored.
			Annotations(
				entgql.RelayConnection(),
				entsql.OnDelete(entsql.Cascade),
			),
		edge.To("chat_sessions", ChatSession.Type).
			Annotations(
				entgql.RelayConnection(),
			),
		edge.From("platform_grants", PlatformGrant.Type).
			Ref("user").
			Annotations(
				entgql.RelayConnection(),
			),
	}
}

func (User) Annotations() []schema.Annotation {
	return []schema.Annotation{
		entgql.Mutations(entgql.MutationCreate(), entgql.MutationUpdate()),
		entgql.QueryField(),
		entgql.RelayConnection(),
	}
}

// Policy defines the privacy policy for User entities.
// Users can only see other users who share at least one tenant with them.
// This prevents cross-tenant user enumeration attacks.
//
// AllowSelfUserQueryIfNoTenants sits between the two denials on purpose. A
// signed-in identity with no tenants yet — the self-serve onboarding state —
// must be able to resolve its OWN row so it can create its first workspace;
// DenyIfNoTenants refused even that, which stranded CreateTenant at its own
// creator lookup. The rule narrows the query to the caller's identity before
// allowing it, so the relaxation is exactly one row wide and every other entity
// keeps DenyIfNoTenants unchanged. See rule/rule.go for the full bounds.
//
// Writes end in a terminal deny (#14150). A profile field (name, title)
// changes for the caller updateUser admits (rule.CanEditUserProfile), a user
// creates only their own row, and a user adds only policy bindings and
// releases to their own row (rule/user_rules.go). Every other column and edge,
// and every delete, needs a stored allow: the Kratos webhook, bootstrap, dev
// login, the canary identity command and the super-admin deactivation
// mutations all write under adminctx.AsAdmin, which returns before any rule
// runs. Without the deny the policy exhausts to allow.
func (User) Policy() ent.Policy {
	return privacy.Policy{
		Query: privacy.QueryPolicy{
			rule.DenyIfNoViewer(),
			rule.AllowSelfUserQueryIfNoTenants(),
			rule.DenyIfNoTenants(),
			rule.FilterAccessibleTenants(),
		},
		Mutation: privacy.MutationPolicy{
			rule.DenyIfNoViewer(),
			rule.DenyUserMembershipEdgeMutation(),
			rule.AllowUserCreateIfOwnIdentity(),
			rule.AllowUserProfileUpdate(),
			privacy.AlwaysDenyRule(),
		},
	}
}
