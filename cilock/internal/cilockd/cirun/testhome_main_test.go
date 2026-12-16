// jade:ring local

package cirun

import (
	"fmt"
	"os"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/testhome"
)

// AsCilockEnv names the variable that makes this test binary act as cilock
// instead of running tests: a test hands the Runner a wrapper that sets it
// and executes this binary, so the run under test is a real `cilock run`
// (real_run_executable_linux_test.go, #25614).
const AsCilockEnv = "CIRUN_TEST_AS_CILOCK"

// AsCilock is set by the external test package, which links cilock's CLI
// (this package cannot import it), and returns the exit code.
var AsCilock func(args []string) int

// TestMain isolates the cilock credential store for these tests and runs
// them behind the egress guard (testhome, #11258).
func TestMain(m *testing.M) {
	if os.Getenv(AsCilockEnv) != "" {
		if AsCilock == nil {
			fmt.Fprintln(os.Stderr, "this test binary was asked to act as cilock, but no test package linked it")
			os.Exit(2)
		}
		os.Exit(AsCilock(os.Args[1:]))
	}
	os.Exit(testhome.Main(m))
}
