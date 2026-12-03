// jade:ring local

package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestNoPIVSignerTagBuildsAStaticBinary: the PIV signer reaches PC/SC through
// goscard and purego, and purego's fakecgo imports libc dynamically even with
// CGO_ENABLED=0, so any cilock that links it gets a PT_INTERP and NEEDED
// libc.so.6 and cannot exec on a musl or minimal host (#24902). The appliance's
// offline verifier builds with -tags no_piv_signer; that build must leave purego
// out entirely, and the default build must still carry the signer.
func TestNoPIVSignerTagBuildsAStaticBinary(t *testing.T) {
	const purego = "github.com/ebitengine/purego"
	const piv = "github.com/aflock-ai/rookery/plugins/signers/piv"
	deps := func(tags string) map[string]bool {
		t.Helper()
		args := []string{"list", "-deps"}
		if tags != "" {
			args = append(args, "-tags", tags)
		}
		args = append(args, ".")
		cmd := exec.Command("go", args...)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("go %s: %v", strings.Join(args, " "), err)
		}
		set := map[string]bool{}
		for _, p := range strings.Fields(string(out)) {
			set[p] = true
		}
		return set
	}
	if d := deps(""); !d[piv] {
		t.Fatalf("the default build no longer links %s; the tag check below would prove nothing", piv)
	}
	for p := range deps("no_piv_signer") {
		if p == piv || strings.HasPrefix(p, purego) {
			t.Errorf("-tags no_piv_signer still links %s, which makes the verifier dynamically linked", p)
		}
	}
}
