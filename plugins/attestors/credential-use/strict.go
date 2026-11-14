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

package credentialuse

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"time"
	"unicode/utf8"
)

// maxDepth bounds open containers, the outer object included.
const maxDepth = 16

var (
	rawMessageType = reflect.TypeOf(json.RawMessage(nil))
	timeType       = reflect.TypeOf(time.Time{})
)

// StrictUnmarshal decodes one JSON object into v (a pointer to a struct) and
// refuses what encoding/json alone lets through: more than maxBytes, invalid
// UTF-8 or a byte order mark, a key that is not a field's json name byte for
// byte (encoding/json matches keys case-insensitively), a key repeated in
// any object (encoding/json keeps the last), a null anywhere, more than
// maxDepth nested containers, a field without omitempty that is absent
// (encoding/json leaves it zero, so an omitted false and a stated false would
// sign alike), and anything after the object. The structure
// pass reads the same bytes with the same tokenizer the decode then uses,
// so the two cannot disagree about where a value ends.
func StrictUnmarshal(b []byte, v any, maxBytes int) error {
	if len(b) > maxBytes {
		return fmt.Errorf("body is %d bytes, over the %d cap", len(b), maxBytes)
	}
	if !utf8.Valid(b) {
		return errors.New("body is not valid UTF-8")
	}
	if bytes.HasPrefix(b, []byte("\xef\xbb\xbf")) {
		return errors.New("body starts with a byte order mark")
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Pointer || rv.Elem().Kind() != reflect.Struct {
		return errors.New("StrictUnmarshal needs a pointer to a struct")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("body: %w", err)
	}
	if tok != json.Delim('{') {
		return errors.New("body is not a JSON object")
	}
	if err := walkObject(dec, rv.Elem().Type(), 1); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after the object")
	}
	full := json.NewDecoder(bytes.NewReader(b))
	full.DisallowUnknownFields()
	if err := full.Decode(v); err != nil {
		return fmt.Errorf("body: %w", err)
	}
	return nil
}

// walkObject reads an object's members after its '{'. A struct type admits
// exactly its fields' json names; any other type admits any key.
func walkObject(dec *json.Decoder, t reflect.Type, depth int) error {
	if depth > maxDepth {
		return fmt.Errorf("nested deeper than %d", maxDepth)
	}
	fields := structFields(t)
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, _ := tok.(string)
		if seen[key] {
			return fmt.Errorf("key %q appears twice", key)
		}
		seen[key] = true
		var ft reflect.Type
		if fields != nil {
			f, ok := fields[key]
			if !ok {
				return fmt.Errorf("unknown field %q", key)
			}
			ft = f.typ
		}
		if err := walkValue(dec, ft, depth); err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
	}
	if _, err := dec.Token(); err != nil { // '}'
		return err
	}
	for name, f := range fields {
		if f.required && !seen[name] {
			return fmt.Errorf("field %q is missing", name)
		}
	}
	return nil
}

func walkValue(dec *json.Decoder, t reflect.Type, depth int) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch tok {
	case nil:
		return errors.New("null is not a value here")
	case json.Delim('{'):
		return walkObject(dec, t, depth+1)
	case json.Delim('['):
		if depth+1 > maxDepth {
			return fmt.Errorf("nested deeper than %d", maxDepth)
		}
		var elem reflect.Type
		if t != nil && (t.Kind() == reflect.Slice || t.Kind() == reflect.Array) && t != rawMessageType {
			elem = t.Elem()
		}
		for dec.More() {
			if err := walkValue(dec, elem, depth+1); err != nil {
				return err
			}
		}
		_, err := dec.Token() // ']'
		return err
	}
	return nil
}

// field is one json member of a struct: its type, and whether the struct
// always writes it (no omitempty).
type field struct {
	typ      reflect.Type
	required bool
}

// structFields maps a struct's json names to their fields, or returns nil for
// a type of open shape (map, json.RawMessage, interface, time.Time).
func structFields(t reflect.Type) map[string]field {
	if t == nil || t.Kind() != reflect.Struct || t == timeType {
		return nil
	}
	out := map[string]field{}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" {
			continue
		}
		if f.Anonymous && name == "" {
			for k, v := range structFields(f.Type) {
				out[k] = v
			}
			continue
		}
		if name == "" {
			name = f.Name
		}
		out[name] = field{typ: f.Type, required: !hasOption(opts, "omitempty") && !hasOption(opts, "omitzero")}
	}
	return out
}

func hasOption(opts, want string) bool {
	for _, o := range strings.Split(opts, ",") {
		if o == want {
			return true
		}
	}
	return false
}
