// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package commandrun

import (
	"reflect"
	"strings"

	"github.com/invopop/jsonschema"
)

// v02Schema is the JSON Schema of the signed v0.2 predicate: V02Predicate as
// MarshalJSON emits it.
//
// Reflection alone does not describe those bytes. invopop marks a field
// without omitempty as required and types a slice "array", but encoding/json
// writes a nil slice, map or pointer as null: an untraced run signs
// "digests":null, "paths":null, "comms":null. So every such field also
// admits null, exactly where Go can emit it, and nowhere else.
func v02Schema() *jsonschema.Schema {
	s := jsonschema.Reflect(&V02Predicate{})
	admitNullWhereEncodingJSONEmitsIt(s.Definitions, reflect.TypeOf(V02Predicate{}), map[reflect.Type]bool{})
	return s
}

func admitNullWhereEncodingJSONEmitsIt(defs jsonschema.Definitions, t reflect.Type, seen map[reflect.Type]bool) {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice || t.Kind() == reflect.Array || t.Kind() == reflect.Map {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct || seen[t] {
		return
	}
	seen[t] = true
	admitNullInFields(defs, defs[t.Name()], t, seen)
}

// admitNullInFields applies the rule to t's fields as properties of def. An
// embedded struct's fields are def's own: encoding/json and invopop both
// flatten them into the outer object.
func admitNullInFields(defs jsonschema.Definitions, def *jsonschema.Schema, t reflect.Type, seen map[reflect.Type]bool) {
	for i := range t.NumField() {
		f := t.Field(i)
		if f.Anonymous && f.Tag.Get("json") == "" && f.Type.Kind() == reflect.Struct {
			admitNullInFields(defs, def, f.Type, seen)
			continue
		}
		if !f.IsExported() {
			continue
		}
		admitNullWhereEncodingJSONEmitsIt(defs, f.Type, seen)
		tag := f.Tag.Get("json")
		if tag == "-" || def == nil || def.Properties == nil {
			continue
		}
		name, opts, _ := strings.Cut(tag, ",")
		if name == "" {
			name = f.Name
		}
		if strings.Contains(","+opts+",", ",omitempty,") {
			continue // a nil value is omitted, never written as null
		}
		switch f.Type.Kind() {
		case reflect.Slice, reflect.Map, reflect.Pointer, reflect.Interface:
		default:
			continue
		}
		if p, ok := def.Properties.Get(name); ok && p != nil {
			def.Properties.Set(name, &jsonschema.Schema{AnyOf: []*jsonschema.Schema{p, {Type: "null"}}})
		}
	}
}
