// jade:ring local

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
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// ErrNoFunctionaryMatched replaced two bare fmt.Errorf calls. Each case
// rebuilds the error exactly as the old code did and requires the typed
// error to render the same bytes, so a log matcher keyed on the old text
// keeps matching.
func TestErrNoFunctionaryMatchedErrorUnchanged(t *testing.T) {
	warnings := []string{"failed to validate functionary of KeyID k1 in step build: bad uri", "second"}
	causes := []error{errors.New("cert uri x not allowed"), errors.New("key mismatch")}

	oldStep := func(name string, warnings []string) error {
		reason := fmt.Errorf("no verifiers matched the allowed functionaries for step %s", name)
		if len(warnings) > 0 {
			reason = fmt.Errorf("%w: %s", reason, strings.Join(warnings, "; "))
		}
		return reason
	}
	oldExternal := func(name string, errs []error) error {
		reason := fmt.Errorf("no verifiers matched with allowed functionaries for external attestation %q", name)
		if len(errs) > 0 {
			reason = fmt.Errorf("%w: %w", reason, errors.Join(errs...))
		}
		return reason
	}

	for _, tc := range []struct {
		name     string
		old, got error
	}{
		{"step, no warnings", oldStep("build", nil), ErrNoFunctionaryMatched{Step: "build"}},
		{"step, warnings", oldStep("build", warnings), ErrNoFunctionaryMatched{Step: "build", Warnings: warnings}},
		{"external, no causes", oldExternal("release-gate", nil), ErrNoFunctionaryMatched{External: "release-gate"}},
		{"external, causes", oldExternal("release-gate", causes), ErrNoFunctionaryMatched{External: "release-gate", Causes: causes}},
		{"external, nil causes", oldExternal("release-gate", []error{nil, nil}), ErrNoFunctionaryMatched{External: "release-gate", Causes: []error{nil, nil}}},
		{"external, a nil cause", oldExternal("release-gate", []error{nil, causes[0]}), ErrNoFunctionaryMatched{External: "release-gate", Causes: []error{nil, causes[0]}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.old.Error(), tc.got.Error())
		})
	}

	// The external causes stay reachable, as they were through %w.
	assert.ErrorIs(t, ErrNoFunctionaryMatched{External: "x", Causes: causes}, causes[1])

	// Nil causes neither panic a walker nor show up in the tree.
	assert.Empty(t, ErrNoFunctionaryMatched{External: "x", Causes: []error{nil, nil}}.Unwrap())
	assert.Equal(t, []error{causes[0]}, ErrNoFunctionaryMatched{External: "x", Causes: []error{nil, causes[0], nil}}.Unwrap())
	var target ErrNoPassedCollections
	assert.False(t, errors.As(ErrNoFunctionaryMatched{External: "x", Causes: []error{nil, nil}}, &target))
	assert.ErrorIs(t, ErrNoFunctionaryMatched{External: "x", Causes: []error{nil, causes[0]}}, causes[0])
}
