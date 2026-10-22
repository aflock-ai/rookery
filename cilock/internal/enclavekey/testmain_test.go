// jade:ring local

package enclavekey

import (
	"io"
	"os"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/testhome"
)

// idleChildEnv turns this test binary into a child that reads its stdin to
// EOF and exits: a stand-in helper for the code-signature tests to check.
const idleChildEnv = "ENCLAVEKEY_IDLE_CHILD"

// TestMain isolates the cilock credential store for these tests and runs
// them behind the egress guard (testhome, #11258), unless this process is a
// child a test started.
func TestMain(m *testing.M) {
	if _, ok := os.LookupEnv(idleChildEnv); ok {
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	}
	os.Exit(testhome.Main(m))
}
