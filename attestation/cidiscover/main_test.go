// jade:ring local

package cidiscover

import (
	"os"
	"testing"

	"github.com/aflock-ai/rookery/attestation/egressguard"
)

// TestMain runs these tests behind the egress guard: discovery reaching the
// network would fail here, not pass quietly.
func TestMain(m *testing.M) {
	os.Exit(egressguard.Run(m))
}
