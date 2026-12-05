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

// Package policyinput holds the three predicates a policy evaluation reads
// besides step evidence: declared-work (what a commit is for), policy-addition
// (an agent turns on a class-scoped step for its own change; stricter only)
// and policy-exception (a person waives one declared-waivable step for one
// change; bound to head, tree and base, expiring). Each is the predicate of an
// in-toto Statement v1 in DSSE. The package parses and validates the predicate
// bytes only: the signer, the subjects and whether a statement applies to a
// change are the verifier's to decide. The JSON schemas in schema/ state the
// same shapes, and a test holds the two equal. Design:
// docs/design/planned/policy-additions-and-exceptions.md (judge).
package policyinput

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// Content says whether free text was kept. With ContentDigests every reason is
// dropped and every digest is kept.
type Content string

const (
	ContentFull    Content = "full"
	ContentDigests Content = "digests"
)

// MaxReasonRunes bounds a reason, counted in characters as the schema does.
const MaxReasonRunes = 2000

var (
	sha256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	commitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
	// timePattern is the schema's expires pattern: RFC 3339 with an upper-case
	// T and Z and a '.' before fractional seconds. time.Time alone also takes a
	// ',' there.
	timePattern = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$`)
	// printablePattern is printable ASCII without '"' or '\'.
	printablePattern = regexp.MustCompile(`^[!#-\[\]-~]+$`)
)

// Digest is an in-toto digest set. It must carry a lowercase hex sha256; other
// algorithms may ride along and are not read.
type Digest map[string]string

func (d Digest) validate() error {
	if !sha256Pattern.MatchString(d["sha256"]) {
		return fmt.Errorf("digest sha256 %q is not lowercase hex sha256", d["sha256"])
	}
	for alg, v := range d {
		if alg == "" || v == "" {
			return fmt.Errorf("digest %q has an empty algorithm or value", alg)
		}
	}
	return nil
}

// Input is one thing a claim depends on, by digest.
type Input struct {
	Name   string `json:"name"`
	URI    string `json:"uri,omitempty"`
	Digest Digest `json:"digest"`
}

func validateInputs(in []Input) error {
	for i, x := range in {
		if x.Name == "" {
			return fmt.Errorf("input %d has no name", i)
		}
		if x.Digest == nil {
			return fmt.Errorf("input %s has no digest", x.Name)
		}
		if err := x.Digest.validate(); err != nil {
			return fmt.Errorf("input %s: %w", x.Name, err)
		}
	}
	return nil
}

// Tool names the program that produced the statement.
type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

func (t *Tool) validate() error {
	if t != nil && (t.Name == "" || t.Version == "") {
		return errors.New("tool needs a name and a version")
	}
	return nil
}

func validateContent(c Content) error {
	if c != ContentFull && c != ContentDigests {
		return fmt.Errorf("content %q is not %q or %q", c, ContentFull, ContentDigests)
	}
	return nil
}

// validateReason applies the content rule: digests drops the reason.
func validateReason(reason string, c Content, required bool) error {
	switch {
	case c == ContentDigests && reason != "":
		return errors.New("content is digests, so the reason must be dropped")
	case c == ContentFull && required && reason == "":
		return errors.New("a reason is required when content is full")
	case utf8.RuneCountInString(reason) > MaxReasonRunes:
		return fmt.Errorf("reason is longer than %d characters", MaxReasonRunes)
	}
	return nil
}

//go:embed schema/*.json
var schemas embed.FS

var schemaFiles = map[string]string{
	DeclaredWorkType:    "schema/declared-work.v0.1.schema.json",
	PolicyAdditionType:  "schema/policy-addition.v0.1.schema.json",
	PolicyExceptionType: "schema/policy-exception.v0.1.schema.json",
}

// Types lists the predicate types this package defines.
func Types() []string {
	return []string{DeclaredWorkType, PolicyAdditionType, PolicyExceptionType}
}

// Schema returns the JSON schema (draft 2020-12) of a predicate type this
// package defines.
func Schema(predicateType string) ([]byte, bool) {
	name, ok := schemaFiles[predicateType]
	if !ok {
		return nil, false
	}
	raw, err := schemas.ReadFile(name)
	return raw, err == nil
}

// decodeStrict decodes exactly one JSON object into v (a pointer to a struct).
// It refuses a member the struct does not declare under exactly that name
// (encoding/json would match "Step" to "step"), a repeated member (it would
// keep the last), a null or an empty string anywhere (no field of these
// predicates is nullable or empty, and a Go zero value would otherwise stand
// in for the value, so an absent member and an empty one read the same), a
// missing member named in required, and anything after the value.
func decodeStrict(raw []byte, v any, required ...string) error {
	if err := refuseDuplicateMembers(raw); err != nil {
		return err
	}
	var generic any
	if err := decodeOne(raw, &generic); err != nil {
		return err
	}
	obj, ok := generic.(map[string]any)
	if !ok {
		return errors.New("predicate is not a JSON object")
	}
	for _, k := range required {
		if _, ok := obj[k]; !ok {
			return fmt.Errorf("%s is missing", k)
		}
	}
	if hasNullOrEmpty(generic) {
		return errors.New("null and the empty string are not values in this predicate")
	}
	if err := exactMembers(generic, reflect.TypeOf(v).Elem(), ""); err != nil {
		return err
	}
	return decodeOne(raw, v)
}

func decodeOne(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after the JSON value")
	}
	return nil
}

// exactMembers walks a decoded JSON value beside the Go type it will decode
// into and refuses any object member that is not a field's exact JSON name.
// A map type (a Digest) takes any member name.
func exactMembers(v any, t reflect.Type, at string) error {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Struct:
		if obj, ok := v.(map[string]any); ok && t != reflect.TypeOf(time.Time{}) {
			return exactStructMembers(obj, t, at)
		}
	case reflect.Slice:
		arr, _ := v.([]any)
		for _, x := range arr {
			if err := exactMembers(x, t.Elem(), at); err != nil {
				return err
			}
		}
	}
	return nil
}

func exactStructMembers(obj map[string]any, t reflect.Type, at string) error {
	fields := map[string]reflect.Type{}
	for i := 0; i < t.NumField(); i++ {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		fields[name] = t.Field(i).Type
	}
	for k, x := range obj {
		ft, ok := fields[k]
		if !ok {
			return fmt.Errorf("unknown member %q%s", k, at)
		}
		if err := exactMembers(x, ft, " in "+k); err != nil {
			return err
		}
	}
	return nil
}

// refuseDuplicateMembers refuses an object, at any depth, that names a member
// twice.
func refuseDuplicateMembers(raw []byte) error {
	return walkValue(json.NewDecoder(bytes.NewReader(raw)), 0)
}

// maxDepth bounds how deeply a predicate nests. The deepest member of these
// shapes is three levels down (inputs[].digest.sha256).
const maxDepth = 16

func walkValue(dec *json.Decoder, depth int) error {
	if depth > maxDepth {
		return fmt.Errorf("JSON nests deeper than %d levels", maxDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch tok {
	case json.Delim('{'):
		err = walkObject(dec, depth)
	case json.Delim('['):
		for err == nil && dec.More() {
			err = walkValue(dec, depth+1)
		}
	default:
		return nil
	}
	if err != nil {
		return err
	}
	_, err = dec.Token()
	return err
}

func walkObject(dec *json.Decoder, depth int) error {
	seen := map[string]bool{}
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return err
		}
		key, _ := k.(string)
		if seen[key] {
			return fmt.Errorf("member %q appears twice", key)
		}
		seen[key] = true
		if err := walkValue(dec, depth+1); err != nil {
			return err
		}
	}
	return nil
}

func hasNullOrEmpty(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case string:
		return t == ""
	case map[string]any:
		for _, x := range t {
			if hasNullOrEmpty(x) {
				return true
			}
		}
	case []any:
		for _, x := range t {
			if hasNullOrEmpty(x) {
				return true
			}
		}
	}
	return false
}
