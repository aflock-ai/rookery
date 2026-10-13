// jade:ring local

//go:build !linux

package commandrun

import (
	"os"
	"testing"

	"github.com/aflock-ai/rookery/attestation/egressguard"
)

// TestMain runs this package's tests behind the egress guard: a request to
// any non-loopback host, from the test or from a child it starts (npm, curl),
// is refused and named, and the package fails (#12318). On linux the
// host-tracing TestMain in host_tracing_guard_linux_test.go installs it.
func TestMain(m *testing.M) {
	disableTelemetryForTests()
	os.Exit(egressguard.Run(m))
}
