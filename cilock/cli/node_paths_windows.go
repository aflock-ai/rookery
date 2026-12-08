//go:build windows

package cli

import (
	"os"
	"path/filepath"

	"github.com/aflock-ai/rookery/cilock/internal/nodetpm"
)

// defaultTPMDevice names TBS: Windows has no TPM device node.
const defaultTPMDevice = nodetpm.DefaultDevice

// defaultNodeStateDir is under ProgramData, where a service account's state
// belongs. nodeenroll creates it with a DACL that grants only the account
// running the node, whatever ProgramData's own ACL says.
var defaultNodeStateDir = nodeStateDir()

// nodeStateDir reads ProgramData when called, so a test can set it first.
func nodeStateDir() string { return filepath.Join(programData(), "cilockd", "node") }

func programData() string {
	if d := os.Getenv("ProgramData"); d != "" {
		return d
	}
	return `C:\ProgramData`
}
