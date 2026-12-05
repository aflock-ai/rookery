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

package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/sigstore/fulcio/pkg/certificate"
)

// A v0.1 policy decodes leniently (decode.go), so encoding/json drops a member
// it does not recognise. In most of a policy that loses a comment. In a
// functionary or a constraint it loses a pin: certConstraint.extensions
// .source_repository_uri is not SourceRepositoryURI (json folds case, not
// underscores), so the repository the author named is never checked and the
// policy verifies as if the pin were absent (#13103).
//
// checkV01ConstraintMembers re-reads every functionary and every
// timestampConstraint of a v0.1 payload with the strict decoder v0.2 uses, so
// the functionary, its certConstraint, the certConstraint's extensions and the
// timestamp window are each held to their declared members. It walks the raw
// document with a token reader rather than a struct, so a member repeated
// under a case-folded spelling ("certConstraint" then "certconstraint"), which
// encoding/json merges into one value, is checked in every occurrence.
// Everything else in a v0.1 policy keeps its lenient meaning.

// ErrUnknownConstraintMember is a v0.1 policy whose functionary or constraint
// carries a member the verifier does not know, so the pin it names would not
// be enforced.
type ErrUnknownConstraintMember struct {
	// Where locates the object: `step "build" functionary 0`.
	Where string
	// Member is the unrecognised member name, when the decoder named one.
	Member string
	// Nearest is the declared member Member most likely meant, or "".
	Nearest string
	// Err is the strict decoder's error.
	Err error
}

func (e ErrUnknownConstraintMember) Error() string {
	msg := fmt.Sprintf("policy %s: %v; the verifier would not enforce it", e.Where, e.Err)
	if e.Nearest != "" {
		msg += fmt.Sprintf(" (did you mean %q?)", e.Nearest)
	}
	return msg
}

func (e ErrUnknownConstraintMember) Unwrap() error { return e.Err }

// checkV01ConstraintMembers returns the first functionary or timestamp
// constraint in payload that the strict decoder refuses. payload has already
// decoded leniently into a Policy, so every value has the kind Policy expects.
func checkV01ConstraintMembers(payload []byte) error {
	return forEachMember(payload, func(key string, value json.RawMessage) error {
		var kind string
		switch {
		case strings.EqualFold(key, "steps"):
			kind = "step"
		case strings.EqualFold(key, "externalAttestations"):
			kind = "external attestation"
		case strings.EqualFold(key, "additions"):
			kind = "addition"
		default:
			return nil
		}
		return forEachMember(value, func(name string, carrier json.RawMessage) error {
			return checkConstraintCarrier(fmt.Sprintf("%s %q", kind, name), carrier)
		})
	})
}

// checkConstraintCarrier checks the functionaries and timestampConstraint of
// one step or external attestation.
func checkConstraintCarrier(where string, carrier json.RawMessage) error {
	return forEachMember(carrier, func(key string, value json.RawMessage) error {
		switch {
		case strings.EqualFold(key, "functionaries"):
			var functionaries []json.RawMessage
			if err := json.Unmarshal(value, &functionaries); err != nil {
				return err
			}
			for i, raw := range functionaries {
				var f Functionary
				if err := decodeStrictMember(raw, &f); err != nil {
					return unknownConstraintMember(fmt.Sprintf("%s functionary %d", where, i), err)
				}
			}
		case strings.EqualFold(key, "waiver"):
			return checkConstraintCarrier(where+" waiver", value)
		case strings.EqualFold(key, "timestampConstraint"):
			var tc TimestampConstraint
			if err := decodeStrictMember(value, &tc); err != nil {
				return unknownConstraintMember(where+" timestampConstraint", err)
			}
		}
		return nil
	})
}

// decodeStrictMember is decodeStrict for one member value; null is the zero
// value, exactly as the lenient decode read it.
func decodeStrictMember(raw json.RawMessage, target interface{}) error {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil
	}
	return decodeStrict(raw, target)
}

// forEachMember calls fn for every member of the JSON object obj, in document
// order and including repeated names. null is an object with no members.
func forEachMember(obj json.RawMessage, fn func(key string, value json.RawMessage) error) error {
	dec := json.NewDecoder(bytes.NewReader(obj))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		return nil
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return fmt.Errorf("expected a JSON object, got %v", tok)
	}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := keyTok.(string)
		if !ok {
			return fmt.Errorf("expected an object member name, got %v", keyTok)
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return err
		}
		if err := fn(key, value); err != nil {
			return err
		}
	}
	return nil
}

// unknownConstraintMember wraps a strict-decode failure, naming the member and
// the declared member it most likely meant.
func unknownConstraintMember(where string, err error) error {
	e := ErrUnknownConstraintMember{Where: where, Err: err}
	const prefix = `json: unknown field "`
	if msg := err.Error(); strings.HasPrefix(msg, prefix) && strings.HasSuffix(msg, `"`) {
		e.Member = strings.TrimSuffix(strings.TrimPrefix(msg, prefix), `"`)
		e.Nearest = nearestConstraintMember(e.Member)
	}
	return e
}

// constraintMemberTypes are the types checkConstraintCarrier holds to their
// declared members.
var constraintMemberTypes = []reflect.Type{
	reflect.TypeOf(Functionary{}),
	reflect.TypeOf(CertConstraint{}),
	reflect.TypeOf(certificate.Extensions{}),
	reflect.TypeOf(TimestampConstraint{}),
}

// nearestConstraintMember returns the declared member of a constraint type
// that equals member once case, "_" and "-" are ignored, or "".
func nearestConstraintMember(member string) string {
	norm := func(s string) string {
		return strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(s))
	}
	want := norm(member)
	for _, t := range constraintMemberTypes {
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if !f.IsExported() {
				continue
			}
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if name == "-" {
				continue
			}
			if name == "" {
				name = f.Name
			}
			if norm(name) == want {
				return name
			}
		}
	}
	return ""
}

// UnknownConstraintMemberObserver receives each unknown constraint member
// DecodePolicyEnvelope lets through because RejectUnknownConstraintMembers is
// off. policySHA256 is the hex SHA-256 of the decoded payload bytes.
type UnknownConstraintMemberObserver func(policySHA256 string, member ErrUnknownConstraintMember)

// unknownConstraintMemberObserver is nil by default: the member is logged at
// WARN. An embedder that observes before it enforces (Judge) installs its own,
// to count hits with its own identifiers and rate limit.
var unknownConstraintMemberObserver UnknownConstraintMemberObserver

// SetUnknownConstraintMemberObserver replaces the observer; nil restores the
// WARN log. Process-wide, like SetHardening, and not safe to call
// concurrently with decoding.
func SetUnknownConstraintMemberObserver(fn UnknownConstraintMemberObserver) {
	unknownConstraintMemberObserver = fn
}

// observeUnknownConstraintMember reports an unknown member that is not being
// refused.
func observeUnknownConstraintMember(payload []byte, err error) {
	var member ErrUnknownConstraintMember
	if fn := unknownConstraintMemberObserver; fn != nil && errors.As(err, &member) {
		sum := sha256.Sum256(payload)
		fn(hex.EncodeToString(sum[:]), member)
		return
	}
	log.Warnf("%v (not enforced: set HardeningOptions.RejectUnknownConstraintMembers, or use cilock's default --policy-hardening=enforce)", err)
}

// errUnknownConstraintMember reports whether err is a refusal by
// checkV01ConstraintMembers, as opposed to a document it could not read.
func errUnknownConstraintMember(err error) bool {
	var e ErrUnknownConstraintMember
	return errors.As(err, &e)
}
