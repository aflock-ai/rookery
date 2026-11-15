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
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// traceLintGaps are lintRows (regolint_test.go, the table the fail-open lint
// is held to) that the observer gets wrong, with why. The table's ground
// truth is the engine itself on an empty predicate.
var traceLintGaps = map[string]string{}

// traceStricterRows are lintRows with no finding that the observer refuses on
// purpose with the flag on: the row, and the text its refusal carries. Each
// reads a field the empty predicate lacks in a deny body, so the engine admits
// because the body is undefined, and the missing-field check refuses it.
var traceStricterRows = map[string]string{
	"user-bound variable":                  "#9820",
	"type-checked before the negation":     "#9820",
	"rule deny never reaches":              "#9820",
	"the same constant argument both ways": "#9820",
	"the same input argument both ways":    "#9820",
	"the same input through two names":     "#9820",
	"nested calls with the same argument":  "#9820",
}

// The same table the lint is tested against, replayed with
// EnforceRegoTraceUndefined: a deny on {} is the engine's verdict, an admit
// on {} that rests on a finding is refused, anything else is the engine's.
func TestTraceAgreesWithLintTable(t *testing.T) {
	pass, total := 0, 0
	for _, row := range lintRows {
		t.Run(row.name, func(t *testing.T) {
			findings, err := LintRegoFailOpen(row.name, row.module)
			require.NoError(t, err)
			h := Hardening()
			h.EnforceRegoTraceUndefined = true
			withHardening(t, h)
			forgetFailOpenLint(t)
			forgetStrictCaches(t)
			err = EvaluateRegoPolicy(&lintAttestor{}, []RegoPolicy{{Name: row.name, Module: []byte(row.module)}})
			var denied ErrPolicyDenied
			var ok bool
			switch {
			case row.firesOnMissing:
				ok = errors.As(err, &denied)
			case len(findings) > 0 && row.guarded:
				ok = err == nil
			case len(findings) > 0:
				ok = err != nil && !errors.As(err, &denied)
			default:
				// No finding: the engine's own verdict stands, so an admit is
				// an admit. A refusal is allowed only where the table names
				// it as the observer's intended stricter verdict.
				if want, stricter := traceStricterRows[row.name]; stricter {
					ok = err != nil && !errors.As(err, &denied) && strings.Contains(err.Error(), want)
				} else {
					ok = err == nil
				}
			}
			total++
			if ok {
				pass++
				return
			}
			if why, known := traceLintGaps[row.name]; known {
				t.Logf("KNOWN GAP (%s): err=%v", why, err)
				return
			}
			t.Errorf("verdict differs from the table: err=%v", err)
		})
	}
	t.Logf("lint table: %d/%d rows agree with the engine's ground truth", pass, total)
}
