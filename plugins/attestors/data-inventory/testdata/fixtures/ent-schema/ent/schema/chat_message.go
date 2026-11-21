package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/dialect"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"example.com/app/ent/entgql"
)

// ChatMessage represents a single message in a chat session.
// Messages are ordered by created_at and include both user input and assistant responses.
// Tool call/result data is stored as JSON for full round-trip fidelity.
type ChatMessage struct {
	ent.Schema
}

func (ChatMessage) Mixin() []ent.Mixin {
	return []ent.Mixin{
		MetaDataMixin{},
		TenantMixin{},
	}
}

func (ChatMessage) Fields() []ent.Field {
	return []ent.Field{
		field.Enum("role").
			Values("USER", "ASSISTANT", "SYSTEM", "TOOL").
			Comment("Who sent this message"),
		field.String("content").
			SchemaType(map[string]string{
				dialect.Postgres: "text",
			}).
			Default("").
			Comment("Message text content or tool output"),
		field.JSON("tool_calls", []map[string]interface{}{}).
			Optional().
			Annotations(entgql.Skip()).
			Comment("Tool calls made by the assistant (name, id, input JSON)"),
		field.JSON("tool_results", []map[string]interface{}{}).
			Optional().
			Annotations(entgql.Skip()).
			Comment("Tool execution results (tool_use_id, output, is_error)"),
		field.Int("tokens_in").
			Optional().
			Nillable().
			Comment("Input tokens consumed by this message turn"),
		field.Int("tokens_out").
			Optional().
			Nillable().
			Comment("Output tokens produced by this message turn"),
		field.Float("cost_usd").
			Optional().
			Nillable().
			// TestifySec's own platform spend — never tenant-readable.
			// Deliberately NOT the bare entgql.Skip() used by tool_calls /
			// tool_results above: bare Skip is SkipAll, and here it would strip
			// CreateChatMessageInput.costUsd behind the live createChatMessage
			// mutation. Token counts stay visible.
			Annotations(entgql.Skip(entgql.SkipType | entgql.SkipWhereInput | entgql.SkipOrderField)).
			Comment("Cost in USD for this message turn"),
		field.JSON("page_context", map[string]interface{}{}).
			Optional().
			Comment("Snapshot of what the user was viewing when this message was sent"),
	}
}

func (ChatMessage) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("session", ChatSession.Type).
			Ref("messages").
			Unique().
			Required().
			Comment("The chat session this message belongs to"),
	}
}

func (ChatMessage) Indexes() []ent.Index {
	return []ent.Index{
		index.Edges("session"),
	}
}

func (ChatMessage) Annotations() []schema.Annotation {
	return []schema.Annotation{
		entgql.QueryField(),
		entgql.RelayConnection(),
		entgql.Mutations(entgql.MutationCreate()),
	}
}
