// jade:ring local

package assurance_test

import (
	"testing"

	"github.com/aflock-ai/rookery/attestation/assurance"
	"github.com/aflock-ai/rookery/attestation/assurance/assurancetest"
)

func TestLevelSharedTable(t *testing.T) {
	if !assurance.OID.Equal(assurancetest.OID) {
		t.Fatalf("OID %v, table spells %v", assurance.OID, assurancetest.OID)
	}
	for _, c := range assurancetest.Cases() {
		t.Run(c.Name, func(t *testing.T) {
			level, err := assurance.Level(c.Exts)
			if level != c.Level {
				t.Fatalf("Level = %q (err %v), want %q", level, err, c.Level)
			}
			// Present and no level is refused out loud, never read as absent.
			if refused := c.Present && c.Level == ""; refused != (err != nil) {
				t.Fatalf("err = %v, want an error: %v", err, refused)
			}
			if _, present, _ := assurance.ACR(c.Exts); present != c.Present {
				t.Fatalf("ACR present = %v, want %v", present, c.Present)
			}
		})
	}
}
