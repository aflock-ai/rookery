// jade:ring local
package main

import (
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/signer/kms"
	"github.com/aflock-ai/rookery/cilock/cli"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// TestDefaultBinaryRegistersNoKMSFlags: the release binary links no KMS
// backend (main.go: KMS is a rookery-builder opt-in), so every KMS ref fails.
// It must not offer --signer-kms-* or --verifier-kms-* flags that can only
// fail at signing time; an unknown flag at parse time is the honest answer
// (#13282). This test is package main, so it sees exactly the release's
// plugin set.
func TestDefaultBinaryRegistersNoKMSFlags(t *testing.T) {
	if n := len(kms.ProviderOptions()); n != 0 {
		t.Fatalf("this test assumes the default binary links no KMS backend; %d are linked", n)
	}
	var found []string
	var walk func(*cobra.Command)
	walk = func(c *cobra.Command) {
		c.Flags().VisitAll(func(f *pflag.Flag) {
			if strings.HasPrefix(f.Name, "signer-kms-") || strings.HasPrefix(f.Name, "verifier-kms-") {
				found = append(found, c.CommandPath()+" --"+f.Name)
			}
		})
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(cli.New())
	if len(found) > 0 {
		t.Fatalf("the default binary links no KMS backend but registers KMS flags:\n  %s", strings.Join(found, "\n  "))
	}
}
