// jade:ring local

package policy

import (
	"testing"

	"github.com/aflock-ai/rookery/attestation/evidenceseal"
	"github.com/aflock-ai/rookery/attestation/source"
)

// TestCompactPassedKeepsStored: cilock verify checks countersign records
// against a passing collection's stored-bytes record after the gate has
// compacted it (#25757).
func TestCompactPassedKeepsStored(t *testing.T) {
	stored := evidenceseal.StoredOf([]byte("envelope bytes"))
	var cvr source.CollectionVerificationResult
	cvr.Reference = "ref"
	cvr.Stored = &stored
	if got := compactPassed(cvr).Stored; got == nil || *got != stored {
		t.Fatalf("compactPassed dropped Stored: %+v", got)
	}
}
