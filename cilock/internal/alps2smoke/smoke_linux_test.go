// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build linux && alps2smoke

// The smoke runs in two phases, because only the node account (or root) may
// ask for a launch and only a logged-in user may read Archivista:
//
//	go test -c -tags alps2smoke -o alps2smoke.test ./internal/alps2smoke
//
//	# phase 1, as the node account: a signed launch and a forged one
//	sudo -u cilock-node /usr/bin/env SMOKE_CILOCK=/home/nkennedy/cilock-smoke/cilock \
//	  SMOKE_AGENT_USER=cilock-agent1 SMOKE_WORKSPACE=/srv/cilock-agent1 \
//	  SMOKE_STATE=/tmp/alps2smoke/state.json ./alps2smoke.test -test.v -test.run 'TestLaunch'
//
//	# phase 2, as a user logged in to the tenant: verify credits the boundary
//	SMOKE_HOME=$HOME SMOKE_CILOCK=/home/nkennedy/cilock-smoke/cilock SMOKE_STATE=/tmp/alps2smoke/state.json \
//	  SMOKE_PLATFORM_URL=https://platform.testifysec.com SMOKE_PRINCIPAL=spiffe://... \
//	  ./alps2smoke.test -test.v -test.run 'TestVerify'
//
// After the node is revoked, phase 2 again with SMOKE_EXPECT_UNCREDITED=1
// asserts the same collection is no longer credited.

package alps2smoke

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/testhome"
	"github.com/stretchr/testify/require"
)

// TestMain isolates HOME like every cilock test package. The one step that
// needs the operator's login, verify, is handed SMOKE_HOME explicitly.
func TestMain(m *testing.M) { os.Exit(testhome.Main(m)) }

// operatorHome is the environment that points a child at the operator's own
// cilock login, which phase 2 needs to read Archivista and the registration.
func operatorHome(t *testing.T) []string {
	h := env(t, "SMOKE_HOME")
	return []string{"HOME=" + h, "XDG_CONFIG_HOME=" + filepath.Join(h, ".config")}
}

// started and ended are the two lines `cilock launch --wait` prints.
type started struct {
	LaunchID      string `json:"launch_id"`
	ReceiptSHA256 string `json:"receipt_sha256"`
	ReceiptGitoid string `json:"receipt_gitoid"`
}

type ended struct {
	LaunchID   string `json:"launch_id"`
	ExitStatus int    `json:"exit_status"`
}

// state is what phase 1 hands phase 2.
type state struct {
	LaunchID      string `json:"launch_id"`
	ReceiptGitoid string `json:"receipt_gitoid"`
	Product       string `json:"product"`
	Content       string `json:"content"`
}

func env(t *testing.T, name string) string {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		t.Skipf("%s is unset: this test runs only on an ALPS 2 host (see the file comment)", name)
	}
	return v
}

func nonce(t *testing.T) string {
	t.Helper()
	b := make([]byte, 8)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return hex.EncodeToString(b)
}

// cilock runs the client binary with the experimental gate on and returns
// stdout; err is the process's exit error.
func cilock(t *testing.T, extraEnv []string, args ...string) (string, string, error) {
	t.Helper()
	cmd := exec.Command(env(t, "SMOKE_CILOCK"), args...) // #nosec G204 -- the operator names the binary under test
	cmd.Env = append(os.Environ(), append([]string{"CILOCK_EXPERIMENTAL_NODE=1"}, extraEnv...)...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	t.Logf("cilock %s\nstdout: %s\nstderr: %s", strings.Join(args, " "), out.String(), errb.String())
	return out.String(), errb.String(), err
}

// launch runs agentArgv in the agent's unit and waits for it to end.
func launch(t *testing.T, agentArgv ...string) (started, ended, error) {
	t.Helper()
	args := append([]string{"launch", "--user", env(t, "SMOKE_AGENT_USER"), "--wait", "--"}, agentArgv...)
	out, _, err := cilock(t, []string{"HOME=" + t.TempDir()}, args...)
	var s started
	var e ended
	sc := bufio.NewScanner(strings.NewReader(out))
	if sc.Scan() {
		require.NoError(t, json.Unmarshal(sc.Bytes(), &s), "the launch line")
	}
	if sc.Scan() {
		require.NoError(t, json.Unmarshal(sc.Bytes(), &e), "the launch.ended line")
	}
	return s, e, err
}

func agentCilock() string {
	if p := os.Getenv("SMOKE_AGENT_CILOCK"); p != "" {
		return p
	}
	return "/usr/libexec/cilock-node/cilock"
}

// runAttestors is the agent run's explicit attestor list. The workspace is
// not a git checkout, and the default list includes git, which fails there
// and fails the run. productType is the one the policy step requires; the
// product attestor records it (command-run is always present too).
var runAttestors = []string{"-a", "product", "-a", "material"}

const productType = "https://aflock.ai/attestations/product/v0.3"

// runArgs is `run` with everything but where it signs: the smoke step, the
// attestors, the working directory and a command writing one product whose
// bytes phase 2 can recompute.
func runArgs(workdir, product, content string) []string {
	args := append([]string{"run", "--step", "smoke"}, runAttestors...)
	return append(args, "--workingdir", workdir, "--",
		"/bin/sh", "-c", fmt.Sprintf("printf '%%s' '%s' > '%s'", content, product))
}

// agentRun is the agent's command: cilock run, signing through the node.
func agentRun(t *testing.T, product, content string, extraEnv ...string) []string {
	argv := append([]string{"/usr/bin/env", "CILOCK_EXPERIMENTAL_NODE=1"}, extraEnv...)
	return append(append(argv, agentCilock()), runArgs(env(t, "SMOKE_WORKSPACE"), product, content)...)
}

// A launch whose agent runs `cilock run` ends with status 0: the node signed,
// timestamped and uploaded the collection for that launch.
func TestLaunchSignsThroughTheNode(t *testing.T) {
	statePath := env(t, "SMOKE_STATE")
	n := nonce(t)
	st := state{Product: "alps2-smoke-" + n + ".txt", Content: "alps2 smoke " + n}
	s, e, err := launch(t, agentRun(t, st.Product, st.Content)...)
	require.NoError(t, err)
	require.NotEmpty(t, s.LaunchID)
	require.NotEmpty(t, s.ReceiptGitoid)
	require.Equal(t, s.LaunchID, e.LaunchID)
	require.Zero(t, e.ExitStatus)
	st.LaunchID, st.ReceiptGitoid = s.LaunchID, s.ReceiptGitoid
	b, err := json.Marshal(st)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Dir(statePath), 0o755))
	require.NoError(t, os.WriteFile(statePath, b, 0o644)) // #nosec G306 -- phase 2 runs as another user; nothing secret
}

// An agent that names another launch is refused by its own client before
// anything is signed, so the launch ends non-zero.
func TestLaunchRefusesAForgedLaunchID(t *testing.T) {
	n := nonce(t)
	forged := "CILOCK_LAUNCH_ID=00000000-0000-4000-8000-" + n[:12]
	_, e, err := launch(t, agentRun(t, "forged-"+n+".txt", n, forged)...)
	require.Error(t, err, "the client exits with the agent's status")
	require.NotZero(t, e.ExitStatus)
}

// verify, under a policy whose one step names the agent principal, finds the
// phase-1 collection by its product and credits (or, after revocation, does
// not credit) the launch boundary.
func TestVerifyCreditsTheBoundary(t *testing.T) {
	var st state
	b, err := os.ReadFile(env(t, "SMOKE_STATE"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &st))
	platform, principal := env(t, "SMOKE_PLATFORM_URL"), env(t, "SMOKE_PRINCIPAL")
	dir := t.TempDir()
	artifact := filepath.Join(dir, st.Product)
	require.NoError(t, os.WriteFile(artifact, []byte(st.Content), 0o600))

	source := filepath.Join(dir, "policy.json")
	require.NoError(t, os.WriteFile(source, policySource(t, principal), 0o600))
	hydrated, signed := filepath.Join(dir, "policy.local.json"), filepath.Join(dir, "policy.signed.json")
	_, _, err = cilock(t, nil, "policy", "draft", "-f", source, "-o", hydrated, "--hydrate-local", "--platform-url", platform)
	require.NoError(t, err)
	key, pub := writeKey(t, dir)
	_, _, err = cilock(t, nil, "sign", "--signer-file-key-path", key, "-f", hydrated, "-o", signed)
	require.NoError(t, err)

	out, _, err := cilock(t, operatorHome(t), "verify", "-p", signed, "-k", pub, "-f", artifact, "--platform-url", platform, "--format", "json")
	require.NoError(t, err)
	var v struct {
		Passed    bool `json:"passed"`
		Standards *struct {
			ALPS struct {
				Boundary *struct {
					Credited bool `json:"credited"`
					Failed   []struct {
						Check  string `json:"check"`
						Reason string `json:"reason"`
					} `json:"failed_checks"`
					Receipt struct {
						Gitoid string `json:"gitoid"`
					} `json:"receipt"`
				} `json:"boundary"`
			} `json:"alps"`
		} `json:"standards"`
	}
	require.NoError(t, json.Unmarshal([]byte(lastJSONLine(t, out)), &v))
	require.True(t, v.Passed, "the policy verified")
	require.NotNil(t, v.Standards)
	bd := v.Standards.ALPS.Boundary
	require.NotNil(t, bd, "verify judged the launch boundary")
	require.True(t, sameGitoid(bd.Receipt.Gitoid, st.ReceiptGitoid), "judged receipt %q, launched %q", bd.Receipt.Gitoid, st.ReceiptGitoid)
	if os.Getenv("SMOKE_EXPECT_UNCREDITED") == "1" {
		require.False(t, bd.Credited, "a revoked node's boundary is never credited")
		require.NotEmpty(t, bd.Failed)
		return
	}
	// Until B4m and F1d land, a real launch is refused for exactly the
	// reasons nodeevidence.Pending names for the valid vector, every one of
	// them and nothing else; once both land Pending is empty and this
	// requires credited with no failures.
	r := nodeevidence.Result{Credited: bd.Credited}
	for _, f := range bd.Failed {
		r.Failed = append(r.Failed, nodeevidence.Failure{Check: nodeevidence.Check(f.Check), Reason: f.Reason})
	}
	if _, pending := nodeevidence.Pending()["valid"]; pending {
		require.NoError(t, nodeevidence.PendingRefusal("valid", r))
		return
	}
	require.True(t, bd.Credited, "failed checks: %+v", bd.Failed)
	require.Empty(t, bd.Failed)
}

// policySource is one step, signed by the agent principal under the platform
// Fulcio root; draft --hydrate-local fills the two sentinels.
func policySource(t *testing.T, principal string) []byte {
	t.Helper()
	p := smokePolicy(map[string]any{"type": "root", "certConstraint": map[string]any{
		"commonname": "*", "dnsnames": []string{"*"}, "emails": []string{"*"}, "organizations": []string{"*"},
		"uris": []string{principal}, "roots": []string{"fulcio-root"},
	}})
	p["roots"] = map[string]any{"fulcio-root": map[string]any{}}
	p["timestampauthorities"] = map[string]any{"platform-tsa": map[string]any{}}
	b, err := json.Marshal(p)
	require.NoError(t, err)
	return b
}

// smokePolicy is the smoke step under one functionary. A step must require
// at least one attestation: verify rejects every collection for a step that
// requires none (attestation/policy/step.go, "declares no required
// attestations").
func smokePolicy(functionary map[string]any) map[string]any {
	return map[string]any{
		"expires": time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
		"steps": map[string]any{"smoke": map[string]any{
			"name":          "smoke",
			"functionaries": []any{functionary},
			"attestations":  []any{map[string]any{"type": productType}},
		}},
	}
}

// The smoke's own run arguments and policy step, checked offline with only
// the binary: a local key signs the run instead of the node, and verify must
// pass the collection by the product file. This is what a bad attestor list
// or an empty step would fail, before anyone enrols a TPM.
func TestOfflineRunAndPolicyShapeVerify(t *testing.T) {
	env(t, "SMOKE_CILOCK")
	dir := t.TempDir()
	ws := filepath.Join(dir, "ws")
	require.NoError(t, os.Mkdir(ws, 0o700))
	key, pub := writeKey(t, dir)
	n := nonce(t)
	product, content := "alps2-smoke-"+n+".txt", "alps2 smoke "+n
	coll := filepath.Join(dir, "collection.json")
	run := runArgs(ws, product, content) // run's own flags go after the subcommand
	args := append([]string{run[0], "--offline", "--signer-file-key-path", key, "-o", coll}, run[1:]...)
	_, _, err := cilock(t, []string{"HOME=" + dir}, args...)
	require.NoError(t, err)

	pemBytes, err := os.ReadFile(pub) // #nosec G304 -- written above
	require.NoError(t, err)
	sum := sha256.Sum256(pemBytes)
	kid := hex.EncodeToString(sum[:])
	p := smokePolicy(map[string]any{"type": "publickey", "publickeyid": kid})
	p["publickeys"] = map[string]any{kid: map[string]any{"keyid": kid, "key": base64.StdEncoding.EncodeToString(pemBytes)}}
	b, err := json.Marshal(p)
	require.NoError(t, err)
	policy, signed := filepath.Join(dir, "policy.json"), filepath.Join(dir, "policy.signed.json")
	require.NoError(t, os.WriteFile(policy, b, 0o600))
	_, _, err = cilock(t, []string{"HOME=" + dir}, "sign", "--signer-file-key-path", key, "-f", policy, "-o", signed)
	require.NoError(t, err)
	_, _, err = cilock(t, []string{"HOME=" + dir}, "verify", "--offline", "-p", signed, "-k", pub, "-a", coll, "-f", filepath.Join(ws, product))
	require.NoError(t, err, "verify passes the smoke step for the run's own product")
}

// writeKey writes a throwaway policy-signing key and its public half.
func writeKey(t *testing.T, dir string) (string, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(k)
	require.NoError(t, err)
	pubDER, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	require.NoError(t, err)
	key, pub := filepath.Join(dir, "policy.key"), filepath.Join(dir, "policy.pub")
	require.NoError(t, os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(pub, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o600))
	return key, pub
}

// lastJSONLine is the verdict: the last stdout line that is a JSON object.
func lastJSONLine(t *testing.T, out string) string {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.HasPrefix(strings.TrimSpace(lines[i]), "{") {
			return lines[i]
		}
	}
	require.NoError(t, errors.New("verify printed no JSON verdict"))
	return ""
}

// sameGitoid compares two spellings of one gitoid by their sha256 hex.
func sameGitoid(a, b string) bool {
	hexOf := func(s string) string { return s[strings.LastIndexByte(s, ':')+1:] }
	h := hexOf(a)
	return len(h) == sha256.Size*2 && h == hexOf(b)
}
