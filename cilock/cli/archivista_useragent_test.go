// jade:ring local

package cli

import (
	"testing"

	"github.com/aflock-ai/rookery/attestation/archivista"
	"github.com/spf13/cobra"
)

// PDB-41: every Archivista request cilock makes names the subcommand that made
// it, from the command path alone (no args, flags or host).
func TestSetArchivistaUserAgentNamesTheSubcommand(t *testing.T) {
	prev := archivista.ProcessUserAgent()
	t.Cleanup(func() { archivista.SetProcessUserAgent(prev) })

	root := &cobra.Command{Use: "cilock"}
	policy := &cobra.Command{Use: "policy"}
	push := &cobra.Command{Use: "push <file>"}
	verify := &cobra.Command{Use: "verify"}
	policy.AddCommand(push)
	root.AddCommand(policy, verify)

	for _, c := range []struct {
		cmd  *cobra.Command
		want string
	}{
		{verify, "cilock/" + Version + " (verify)"},
		{push, "cilock/" + Version + " (policy push)"},
		{root, "cilock/" + Version},
	} {
		setArchivistaUserAgent(c.cmd)
		if got := archivista.ProcessUserAgent(); got != c.want {
			t.Fatalf("%s: User-Agent = %q, want %q", c.cmd.CommandPath(), got, c.want)
		}
	}
}
