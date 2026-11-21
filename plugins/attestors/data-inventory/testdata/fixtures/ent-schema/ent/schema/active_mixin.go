package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/mixin"
)

// ActiveMixin defines a mixin that adds an is_active field to any entity
// This allows marking entities as active or inactive without deleting them
type ActiveMixin struct {
	mixin.Schema
}

func (ActiveMixin) Fields() []ent.Field {
	return []ent.Field{
		field.Bool("is_active").
			Default(true).
			Comment("Whether the entity is active and can be used in the system"),
	}
}
