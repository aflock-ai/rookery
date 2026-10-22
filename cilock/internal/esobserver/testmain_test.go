// jade:ring local

package esobserver

import (
	"os"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/testhome"
)

// TestMain runs the tests behind testhome's guard (#11258).
func TestMain(m *testing.M) {
	os.Exit(testhome.Main(m))
}
