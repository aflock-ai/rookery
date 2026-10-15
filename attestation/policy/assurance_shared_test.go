// jade:ring local

package policy

import (
	"crypto/x509"
	"testing"

	"github.com/aflock-ai/rookery/attestation/assurance/assurancetest"
)

// TestLeafAssuranceRankSharedTable runs the table judge-api, jade and cilock
// also run (#12619), so the policy engine and the platform read one leaf the
// same way.
func TestLeafAssuranceRankSharedTable(t *testing.T) {
	rank := map[string]int{"": 0, "aal1": 1, "aal2": 2, "aal3": 3}
	for _, c := range assurancetest.Cases() {
		t.Run(c.Name, func(t *testing.T) {
			if got := leafAssuranceRank(&x509.Certificate{Extensions: c.Exts}); got != rank[c.Level] {
				t.Fatalf("leafAssuranceRank = %d, want %d (%q)", got, rank[c.Level], c.Level)
			}
		})
	}
}
