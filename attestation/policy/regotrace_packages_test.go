// jade:ring local

package policy

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// Each package's deny is its own query. Joined into one newline-separated
// query they are a conjunction, so a first package whose deny is undefined
// ended the evaluation before a second package's missing-field read was
// traced (Codex round 3).
func TestTraceCore_PackagesAreSeparateQueries(t *testing.T) {
	undefinedFirst := RegoPolicy{Name: "a", Module: []byte("package a\ndeny = msg { false; msg := \"a\" }\n")}
	emptyFirst := RegoPolicy{Name: "a", Module: []byte("package a\ndeny[msg] { false; msg := \"a\" }\n")}
	second := RegoPolicy{Name: "b", Module: []byte("package b\ndeny[msg] { input.x == \"bad\"; msg := \"x\" }\n")}
	for _, c := range []struct {
		name     string
		policies []RegoPolicy
	}{
		{"first deny undefined", []RegoPolicy{undefinedFirst, second}},
		{"first deny an empty set", []RegoPolicy{emptyFirst, second}},
		{"order reversed", []RegoPolicy{second, undefinedFirst}},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			err := refuseUndefinedByTrace(ctx, c.policies, map[string]interface{}{}, tracePT, reachedMode)
			require.Error(t, err)
			require.Contains(t, err.Error(), "input.x")
			// With the field present the second package reads it fine.
			require.NoError(t, refuseUndefinedByTrace(ctx, c.policies, map[string]interface{}{"x": "bad"}, tracePT, reachedMode))
		})
	}
}
