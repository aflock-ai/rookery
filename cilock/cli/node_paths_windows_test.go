// jade:ring local

//go:build windows

package cli

import (
	"strings"
	"testing"
)

// The Windows node keeps its state under ProgramData and reaches its TPM
// through TBS; neither default is a Linux path.
func TestWindowsNodeDefaults(t *testing.T) {
	t.Setenv("ProgramData", `D:\PD`)
	if got := programData(); got != `D:\PD` {
		t.Fatalf("programData() = %q", got)
	}
	if got := nodeStateDir(); got != `D:\PD\cilockd\node` {
		t.Fatalf("nodeStateDir() = %q, want D:\\PD\\cilockd\\node", got)
	}
	if strings.HasPrefix(defaultNodeStateDir, "/") {
		t.Fatalf("defaultNodeStateDir %q is a Linux path", defaultNodeStateDir)
	}
	if defaultTPMDevice != "tbs" {
		t.Fatalf("defaultTPMDevice = %q, want tbs", defaultTPMDevice)
	}
}
