//go:build !linux

// jade:ring local

package keyguard

import (
	"os"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/testhome"
)

// TestMain isolates the cilock credential store for these tests and runs
// them behind the egress guard (testhome, #11258). On linux the TestMain in
// keyguard_tamper_linux_test.go does the same after its subprocess roles.
func TestMain(m *testing.M) {
	os.Exit(testhome.Main(m))
}
