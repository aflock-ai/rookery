// jade:ring local

package embeddedtrust

import (
	"os"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/testhome"
)

// TestMain runs this package's tests with the credential store isolated (testhome)
// and behind the egress guard: a request to
// any non-loopback host is refused and named, and the package fails (#12318).
func TestMain(m *testing.M) {
	os.Exit(testhome.Main(m))
}
