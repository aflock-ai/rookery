// jade:ring local

package cli

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/nodeenroll"
	"github.com/aflock-ai/rookery/cilock/internal/nodetpm"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/tcp"
)

func nodeTestTPM(t *testing.T) transport.TPM {
	t.Helper()
	bin, err := exec.LookPath("swtpm")
	if err != nil {
		t.Skip("swtpm not on PATH")
	}
	port := func() string {
		l, _ := net.Listen("tcp", "127.0.0.1:0")
		defer l.Close()
		_, p, _ := net.SplitHostPort(l.Addr().String())
		return p
	}
	cp, pp := port(), port()
	cmd := exec.Command(bin, "socket", "--tpm2", "--tpmstate", "dir="+t.TempDir(),
		"--server", "type=tcp,bindaddr=127.0.0.1,port="+cp, "--ctrl", "type=tcp,bindaddr=127.0.0.1,port="+pp,
		"--flags", "not-need-init,startup-clear")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		tpm, err := tcp.Open(tcp.Config{CommandAddress: "127.0.0.1:" + cp, PlatformAddress: "127.0.0.1:" + pp})
		if err == nil {
			t.Cleanup(func() { _ = tpm.Close() })
			return tpm
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
}

func TestNodeStatusPrintsEKFingerprintAndAWSComparand(t *testing.T) {
	tpm := nodeTestTPM(t)
	ek, err := nodetpm.CreateEK(tpm)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := nodetpm.SPKISHA256(ek.Public)
	nodetpm.Flush(tpm, ek)

	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := writeNodeStatus(&out, tpm, dir); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"EK SPKI SHA-256:  " + want, "--key-format der", "node key:         none"} {
		if !strings.Contains(out.String(), s) {
			t.Errorf("status output lacks %q:\n%s", s, out.String())
		}
	}
	// A registered node shows the tenant it registered in, for the approver.
	srk, err := nodetpm.CreateSRK(tpm)
	if err != nil {
		t.Fatal(err)
	}
	key, err := nodetpm.CreateKey(tpm, srk, nodetpm.SigningKeyTemplate())
	nodetpm.Flush(tpm, srk)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(nodeenroll.State{Key: *key, RegistrationGitoid: "gitoid:reg", TenantID: "tenant-7"})
	if err := os.WriteFile(filepath.Join(dir, "node.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := writeNodeStatus(&out, tpm, dir); err != nil || !strings.Contains(out.String(), "tenant:           tenant-7") {
		t.Fatalf("status does not show the tenant: %v\n%s", err, out.String())
	}
	// A state dir others can read is refused, never shown as "not enrolled".
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeNodeStatus(&bytes.Buffer{}, tpm, dir); err == nil {
		t.Fatal("status accepted a 0755 state dir")
	}
}

func TestNodeCommandsAreRegistered(t *testing.T) {
	for _, path := range [][]string{{"node", "enroll"}, {"node", "status"}} {
		c, _, err := New().Find(path)
		if err != nil || c.Name() != path[1] {
			t.Errorf("cilock %s not registered: %v", strings.Join(path, " "), err)
		}
	}
	// The experimental launcher commands join the same group, never a second `node`.
	t.Setenv("CILOCK_EXPERIMENTAL_NODE", "1")
	var nodes int
	for _, c := range New().Commands() {
		if c.Name() == "node" {
			nodes++
		}
	}
	if nodes != 1 {
		t.Fatalf("%d `node` commands registered, want 1", nodes)
	}
}
