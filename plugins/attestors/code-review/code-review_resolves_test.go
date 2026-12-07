// jade:ring local

package code_review

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A person's approval names each critical agent review it answers and each of
// that review's criticals (judge
// docs/design/planned/review-approval-resolves-criticals.md).

func resolvesResult(resolves any) []byte {
	return humanResult(func(m map[string]any) {
		m["approval"] = map[string]any{"kind": "review", "reason": "read each critical; both are residuals", "resolves": resolves}
	})
}

func resolution(digest string, ids ...string) map[string]any {
	return map[string]any{"findingsDigest": digest, "criticals": ids}
}

func TestApprovalRecordsResolves(t *testing.T) {
	b, c := strings.Repeat("b", 64), strings.Repeat("c", 64)
	a := New()
	require.NoError(t, a.Load(resolvesResult([]any{resolution(b, "C1", "C2", "C10"), resolution(c, "C1")})))
	require.Len(t, a.Approval.Resolves, 2)
	assert.Equal(t, Resolution{FindingsDigest: b, Criticals: []string{"C1", "C2", "C10"}}, a.Approval.Resolves[0])
	assert.Equal(t, Resolution{FindingsDigest: c, Criticals: []string{"C1"}}, a.Approval.Resolves[1])
}

func TestApprovalWithoutResolvesIsUnchanged(t *testing.T) {
	a := New()
	require.NoError(t, a.Load(humanResult(nil)))
	assert.Nil(t, a.Approval.Resolves)
}

func TestApprovalRefusesAResolvesItCannotRead(t *testing.T) {
	digest := strings.Repeat("b", 64)
	for name, resolves := range map[string]any{
		"null":              nil,
		"not a list":        resolution(digest, "C1"),
		"empty list":        []any{},
		"review twice":      []any{resolution(digest, "C1"), resolution(digest, "C2")},
		"no digest":         []any{map[string]any{"criticals": []string{"C1"}}},
		"short digest":      []any{resolution("abc", "C1")},
		"upper digest":      []any{resolution(strings.Repeat("B", 64), "C1")},
		"no criticals":      []any{map[string]any{"findingsDigest": digest}},
		"empty criticals":   []any{resolution(digest)},
		"duplicate id":      []any{resolution(digest, "C1", "C1")},
		"zero id":           []any{resolution(digest, "C0")},
		"leading zero":      []any{resolution(digest, "C01")},
		"lower case":        []any{resolution(digest, "c1")},
		"not an id":         []any{resolution(digest, "all")},
		"unknown member":    []any{map[string]any{"findingsDigest": digest, "criticals": []string{"C1"}, "note": "x"}},
		"criticals not str": []any{map[string]any{"findingsDigest": digest, "criticals": []int{1}}},
	} {
		assert.Error(t, New().Load(resolvesResult(resolves)), name)
	}
}

// Go's decoder matches member names case-insensitively, so a later
// "Resolves": null would clear a resolves list the null check had read.
func TestApprovalRefusesASecondSpellingOfResolves(t *testing.T) {
	raw := []byte(`{"head":"` + strings.Repeat("a", 40) + `","verdict":"APPROVED","severity":"clean","scope":"full","finishedAt":1790874709,` +
		`"approval":{"kind":"review","reason":"read each critical; both are residuals","resolves":[{"findingsDigest":"` + strings.Repeat("b", 64) + `","criticals":["C1"]}],"Resolves":null}}`)
	err := New().Load(raw)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "one spelling only")
}
