// jade:ring local

package cidiscover

import (
	"os"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/testhome"
)

// TestMain isolates the cilock credential store for these tests and runs
// them behind the egress guard (testhome, #11258): discovery reaching the
// network would fail here, not pass quietly.
func TestMain(m *testing.M) {
	os.Exit(testhome.Main(m))
}
