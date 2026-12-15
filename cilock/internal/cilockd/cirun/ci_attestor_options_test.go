// jade:ring local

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

package cirun_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/cilock/cli"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd/cirun"
	_ "github.com/aflock-ai/rookery/plugins/attestors/base-ancestry"
	_ "github.com/aflock-ai/rookery/plugins/attestors/git"
	_ "github.com/aflock-ai/rookery/plugins/attestors/sarif"
	_ "github.com/aflock-ai/rookery/plugins/attestors/secretscan"
	_ "github.com/aflock-ai/rookery/plugins/attestors/test-results"
	_ "github.com/aflock-ai/rookery/plugins/signers/file"
	"github.com/stretchr/testify/require"
)

// Build step 3 of docs/design/planned/cilockd-agent-led-gates.md: for each
// attestor a gate's steps use, the agent's option goes through the command
// line cirun.RunArgs builds from a ci_run request into a real `cilock run`,
// and the test finds it in the signed collection. Only the platform is
// replaced: a test key signs and nothing is uploaded. The control run without
// the option shows the option, and not the fixture, made the difference.
// These tests live outside package cli so the attestors they link do not
// change the cli package's flag surface snapshot.

// ciAttestorRun runs req's command line in dir and returns the collection's
// attestations by type.
func ciAttestorRun(t *testing.T, dir string, req cilockd.CIRequest) map[string]json.RawMessage {
	t.Helper()
	state, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	require.NoError(t, os.Chmod(state, 0o700))
	t.Setenv("CILOCK_STATE_DIR", state)
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	keyPath := filepath.Join(t.TempDir(), "key.pem")
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600))
	out := filepath.Join(t.TempDir(), "run.json")

	args := cirun.RunArgs(cilockd.CIJob{Workdir: dir, Request: req}, "https://platform.invalid", out, "n1")
	require.Equal(t, "run", args[0])
	i := slices.Index(args, "--platform-url")
	require.Positive(t, i)
	args = slices.Delete(args, i, i+2)
	cmd := cli.RunCmd()
	cmd.SetArgs(append([]string{"--offline", "--signer-file-key-path", keyPath, "--workingdir", dir, "--capture-mode", "walk"}, args[1:]...))
	require.NoError(t, cmd.ExecuteContext(t.Context()))

	body, err := os.ReadFile(out)
	require.NoError(t, err)
	var env dsse.Envelope
	require.NoError(t, json.Unmarshal(body, &env))
	signer, err := cryptoutil.NewSigner(key, cryptoutil.SignWithHash(crypto.SHA256))
	require.NoError(t, err)
	verifier, err := signer.Verifier()
	require.NoError(t, err)
	_, err = env.Verify(dsse.VerifyWithVerifiers(verifier))
	require.NoError(t, err, "the collection is signed by the run's key")
	var st intoto.Statement
	require.NoError(t, json.Unmarshal(env.Payload, &st))
	var col struct {
		Attestations []struct {
			Type        string          `json:"type"`
			Attestation json.RawMessage `json:"attestation"`
		} `json:"attestations"`
	}
	require.NoError(t, json.Unmarshal(st.Predicate, &col))
	byType := map[string]json.RawMessage{}
	for _, a := range col.Attestations {
		byType[a.Type] = a.Attestation
	}
	return byType
}

// ciPredicate decodes the attestation of the attestor registered as name.
func ciPredicate(t *testing.T, col map[string]json.RawMessage, name string, into any) {
	t.Helper()
	f, ok := attestation.FactoryByName(name)
	require.True(t, ok, "%s is registered", name)
	raw, ok := col[f().Type()]
	require.True(t, ok, "the collection carries %s", name)
	require.NoError(t, json.Unmarshal(raw, into))
}

func ciGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput() // #nosec G204 -- fixed test arguments
	require.NoError(t, err, string(out))
}

// ciCheckout is a git checkout on branch feature, one commit ahead of a local
// main, with no remote: a base or target is found only when named.
func ciCheckout(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	ciGit(t, dir, "init", "-q", "-b", "main")
	ciGit(t, dir, "config", "user.email", "a@b.c")
	ciGit(t, dir, "config", "user.name", "x")
	for _, f := range []string{"a.txt", "b.txt"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, f), []byte(f), 0o600))
		ciGit(t, dir, "add", f)
		ciGit(t, dir, "commit", "-q", "-m", f)
		if f == "a.txt" {
			ciGit(t, dir, "checkout", "-q", "-b", "feature")
		}
	}
	return dir
}

func ciRequest(argv []string, name string, opts map[string]string) cilockd.CIRequest {
	return cilockd.CIRequest{Argv: argv, Attestors: []cilockd.CIAttestor{{Name: name, Options: opts}}}
}

func TestCIOptionBaseAncestryBaseRef(t *testing.T) {
	type pred struct {
		BaseRef       string `json:"base_ref"`
		BaseRefSource string `json:"base_ref_source"`
		Relationship  string `json:"relationship"`
	}
	var with, without pred
	ciPredicate(t, ciAttestorRun(t, ciCheckout(t), ciRequest([]string{"true"}, "base-ancestry", map[string]string{"base-ref": "main"})), "base-ancestry", &with)
	require.Equal(t, pred{BaseRef: "main", BaseRefSource: "flag", Relationship: "current"}, with, "the named base is recorded as the agent's")
	ciPredicate(t, ciAttestorRun(t, ciCheckout(t), ciRequest([]string{"true"}, "base-ancestry", nil)), "base-ancestry", &without)
	require.NotEqual(t, "flag", without.BaseRefSource)
	require.Equal(t, "unknown", without.Relationship, "with no remote and no base named, nothing is established")
}

func TestCIOptionGitChangesTargetRef(t *testing.T) {
	type pred struct {
		Status string `json:"status"`
		Reason string `json:"reason"`
		Target *struct {
			Ref string `json:"ref"`
		} `json:"target"`
		Changes []struct {
			Path string `json:"path"`
		} `json:"changes"`
	}
	var with, without pred
	ciPredicate(t, ciAttestorRun(t, ciCheckout(t), ciRequest([]string{"true"}, "git-changes", map[string]string{"target-ref": "main"})), "git-changes", &with)
	require.NotNil(t, with.Target, "reason %q", with.Reason)
	require.Equal(t, "refs/heads/main", with.Target.Ref, "the target the agent named is recorded")
	require.Len(t, with.Changes, 1)
	require.Equal(t, "b.txt", with.Changes[0].Path)
	ciPredicate(t, ciAttestorRun(t, ciCheckout(t), ciRequest([]string{"true"}, "git-changes", nil)), "git-changes", &without)
	require.Nil(t, without.Target)
	require.Equal(t, "target_unresolved", without.Reason)
}

// The glob is not recorded; what it excluded is, as the product tree's size.
func TestCIOptionProductExcludeGlob(t *testing.T) {
	argv := []string{"sh", "-c", "mkdir dist out && echo a > dist/a && echo b > out/b"}
	type pred struct {
		TreeSize int `json:"treeSize"`
	}
	var with, without pred
	ciPredicate(t, ciAttestorRun(t, ciCheckout(t), ciRequest(argv, "product", map[string]string{"exclude-glob": "dist/**"})), "product", &with)
	ciPredicate(t, ciAttestorRun(t, ciCheckout(t), ciRequest(argv, "product", nil)), "product", &without)
	require.Positive(t, with.TreeSize)
	require.Equal(t, without.TreeSize-1, with.TreeSize, "dist/a is excluded, out/b is not")
}

// An option that hides a finding is recorded beside the clean result, so a
// policy can refuse a widened scan (cilockd-agent-led-gates.md section 4).
func TestCIOptionCredLeakAllowlistIsRecorded(t *testing.T) {
	src := filepath.Join(t.TempDir(), "leak")
	require.NoError(t, os.WriteFile(src, []byte("token "+"ghp_"+"abcdefghij1234567890"+"KLMNOPQRST654321\n"), 0o600))
	argv := []string{"cp", src, "leak.txt"}
	type pred struct {
		Findings []json.RawMessage `json:"findings"`
		Scope    *struct {
			Config *struct {
				Allowlist *struct {
					Regexes []string `json:"regexes"`
				} `json:"allowlist"`
			} `json:"config"`
		} `json:"scope"`
	}
	var with, without pred
	ciPredicate(t, ciAttestorRun(t, ciCheckout(t), ciRequest(argv, "cred-leak", nil)), "cred-leak", &without)
	require.NotEmpty(t, without.Findings, "the key is found")
	ciPredicate(t, ciAttestorRun(t, ciCheckout(t), ciRequest(argv, "cred-leak", map[string]string{"allowlist-regex": ".*"})), "cred-leak", &with)
	require.Empty(t, with.Findings, "the allowlist hides it")
	require.NotNil(t, with.Scope, "and the collection says which allowlist did")
	require.NotNil(t, with.Scope.Config)
	require.NotNil(t, with.Scope.Config.Allowlist)
	require.Equal(t, []string{".*"}, with.Scope.Config.Allowlist.Regexes)
}

// sarif and test-results take no option: each reads the report the command
// wrote, found among the run's products, and records which file it read.
func TestCIReportAttestorsNeedNoOption(t *testing.T) {
	reports := map[string]struct{ file, body string }{
		"sarif":        {"r.sarif", `{"version":"2.1.0","$schema":"https://json.schemastore.org/sarif-2.1.0.json","runs":[{"tool":{"driver":{"name":"t"}},"results":[]}]}`},
		"test-results": {"r.xml", `<testsuites><testsuite name="s" tests="1" failures="0"><testcase name="c" classname="s"/></testsuite></testsuites>`},
	}
	for name, r := range reports {
		t.Run(name, func(t *testing.T) {
			src := filepath.Join(t.TempDir(), r.file)
			require.NoError(t, os.WriteFile(src, []byte(r.body), 0o600))
			var p struct {
				SARIF     string `json:"reportFileName"`
				Predicate struct {
					JUnit string `json:"reportFile"`
				} `json:"predicate"`
			}
			ciPredicate(t, ciAttestorRun(t, ciCheckout(t), ciRequest([]string{"cp", src, r.file}, name, nil)), name, &p)
			require.Equal(t, r.file, p.SARIF+p.Predicate.JUnit)
		})
	}
}
