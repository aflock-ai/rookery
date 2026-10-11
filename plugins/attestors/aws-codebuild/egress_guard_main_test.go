// jade:ring local

package aws_codebuild

import (
	"os"
	"testing"

	"github.com/aflock-ai/rookery/attestation/egressguard"
)

// TestMain runs this package's tests behind the egress guard: a request to
// any non-loopback host is refused and named, and the package fails (#12318).
func TestMain(m *testing.M) {
	os.Exit(egressguard.Run(m))
}
