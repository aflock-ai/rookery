// jade:ring local

package assurance

import (
	"crypto/x509"
	"testing"

	"github.com/aflock-ai/rookery/attestation/assurance/assurancetest"
)

// TestFromLeafSharedTable runs the table every reader of the leaf assurance
// extension runs (#12619). FromLeaf hands back the raw acr for display, so the
// property is: a readable level equals the table's, and a case the table
// refuses is either an error or a value ShortAAL does not know.
func TestFromLeafSharedTable(t *testing.T) {
	for _, c := range assurancetest.Cases() {
		t.Run(c.Name, func(t *testing.T) {
			acr, present, err := FromLeaf(&x509.Certificate{Extensions: c.Exts})
			if present != c.Present {
				t.Fatalf("present = %v, want %v", present, c.Present)
			}
			got := ""
			if err == nil {
				got = ShortAAL(acr)
			}
			if got != c.Level {
				t.Fatalf("level = %q (acr %q, err %v), want %q", got, acr, err, c.Level)
			}
		})
	}
}
