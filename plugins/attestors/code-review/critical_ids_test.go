// jade:ring local

package code_review

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// CriticalIDTable is testdata/critical-ids.json, the table the Go ids and
// judge-reviewed-push v11's rego are both held to.
type criticalIDRow struct {
	Name     string   `json:"name"`
	Findings string   `json:"findings"`
	Lines    []string `json:"lines"`
}

func TestCriticalLinesMatchTheSharedTable(t *testing.T) {
	raw, err := os.ReadFile("testdata/critical-ids.json")
	require.NoError(t, err)
	var rows []criticalIDRow
	require.NoError(t, json.Unmarshal(raw, &rows))
	require.NotEmpty(t, rows)
	for _, r := range rows {
		got := CriticalLines(r.Findings)
		if len(r.Lines) == 0 {
			assert.Empty(t, got, r.Name)
			continue
		}
		assert.Equal(t, r.Lines, got, r.Name)
	}
}

func TestCriticalIDIsOneBased(t *testing.T) {
	assert.Equal(t, "C1", CriticalID(0))
	assert.Equal(t, "C12", CriticalID(11))
	assert.Regexp(t, criticalIDRe, CriticalID(9))
}
