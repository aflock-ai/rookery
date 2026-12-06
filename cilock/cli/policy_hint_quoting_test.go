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

package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// hostilePolicyName is a definition name or tag no shell may split, expand or
// run when an operator pastes a hint that carries it (judge #25054): a single
// quote, a space, $(...), a backtick, ${...}, a semicolon and a newline.
const hostilePolicyName = "a b'; $(echo PWNED) `echo PWNED` ${HOME};\nnext"

// requireOneInertWord asks real shells to expand quoted: bash must read one
// word holding exactly raw, and /bin/sh one word, raw or, for a sh without
// $'...' (dash before 0.5.13), the literal $ and body. A pattern match on the
// hint alone would pass for any consistent-looking quoting scheme. A name
// holding a control character (the newline here) is written as $'...'
// (judge #25106).
func requireOneInertWord(t *testing.T, quoted, raw string) {
	t.Helper()
	literal := ""
	if strings.HasPrefix(quoted, "$'") {
		literal = "$" + quoted[2:len(quoted)-1]
	}
	for _, shell := range []string{"bash", "sh"} {
		path, err := exec.LookPath(shell)
		if err != nil {
			t.Skipf("no %s available: %v", shell, err)
		}
		out, err := exec.Command(path, "-c", `set -- `+quoted+`; printf '%s\n' "$#"; printf '%s' "$1"`).Output() //nolint:gosec // the test feeds the shell this exact string
		if err != nil {
			t.Fatalf("%s rejected %s: %v", shell, quoted, err)
		}
		count, got, _ := strings.Cut(string(out), "\n")
		if count != "1" || (got != raw && (shell == "bash" || got != literal)) {
			t.Fatalf("%s: %s expanded to %s word(s) %q, want one word %q", shell, quoted, count, got, raw)
		}
	}
}

// requireHintCarries checks msg carries raw as one shell word right after
// prefix, and that the word the shell reads back is raw.
func requireHintCarries(t *testing.T, msg, prefix, raw string) {
	t.Helper()
	want := prefix + shellQuote(raw)
	if !strings.Contains(msg, want) {
		t.Fatalf("hint does not carry %q as one quoted word after %q:\n%s", raw, prefix, msg)
	}
	requireOneInertWord(t, shellQuote(raw), raw)
}

func TestPolicyBind_MissingDefinitionHintQuotesTheName(t *testing.T) {
	srv := newPolicyTestServer(t, func(q string, _ map[string]any, w http.ResponseWriter) bool {
		if strings.Contains(q, "CilockPolicyDefByName") {
			_, _ = io.WriteString(w, `{"data":{"policyDefinitions":{"edges":[]}}}`)
			return true
		}
		return false
	})
	stubSession(t, srv.URL)

	_, err := runCmd(t, PolicyBindCmd(), "-d", hostilePolicyName, "-t", "v1", "--product", "svc", "--platform-url", srv.URL)
	if err == nil {
		t.Fatal("bind of a missing definition must fail")
	}
	requireHintCarries(t, err.Error(), "--definition ", hostilePolicyName)
	requireHintCarries(t, err.Error(), "--tag <tag> --platform-url ", srv.URL)
}

func TestPolicyBind_MissingTagHintQuotesNameAndTag(t *testing.T) {
	srv := newPolicyTestServer(t, func(q string, _ map[string]any, w http.ResponseWriter) bool {
		switch {
		case strings.Contains(q, "CilockPolicyDefByName"):
			// The stored name is tenant data: it comes back from the platform.
			_, _ = io.WriteString(w, `{"data":{"policyDefinitions":{"edges":[{"node":{"id":"def-1","name":`+jsonString(t, hostilePolicyName)+`}}]}}}`)
		case strings.Contains(q, "CilockReleaseByTag"):
			_, _ = io.WriteString(w, `{"data":{"policyReleases":{"edges":[]}}}`)
		default:
			return false
		}
		return true
	})
	stubSession(t, srv.URL)

	_, err := runCmd(t, PolicyBindCmd(), "-d", "x", "-t", hostilePolicyName, "--product", "svc", "--platform-url", srv.URL)
	if err == nil {
		t.Fatal("bind of a missing tag must fail")
	}
	requireHintCarries(t, err.Error(), "--definition ", hostilePolicyName)
	requireHintCarries(t, err.Error(), "--tag ", hostilePolicyName)
	requireHintCarries(t, err.Error(), shellQuote(hostilePolicyName)+" --platform-url ", srv.URL)
}

func TestPolicyPush_BindHintQuotesNameAndTag(t *testing.T) {
	srv := newPolicyTestServer(t, func(q string, _ map[string]any, w http.ResponseWriter) bool {
		switch {
		case strings.Contains(q, "CilockDsseByGitoid"):
			_, _ = io.WriteString(w, `{"data":{"dsses":{"edges":[{"node":{"id":"dsse-1"}}]}}}`)
		case strings.Contains(q, "CilockPolicyDefByName"):
			_, _ = io.WriteString(w, `{"data":{"policyDefinitions":{"edges":[{"node":{"id":"def-1","name":`+jsonString(t, hostilePolicyName)+`}}]}}}`)
		case strings.Contains(q, "CilockCreatePolicyRelease"):
			_, _ = io.WriteString(w, `{"data":{"createPolicyRelease":{"id":"rel-1","tag":`+jsonString(t, hostilePolicyName)+`}}}`)
		default:
			return false
		}
		return true
	})
	stubSession(t, srv.URL)
	installFakeUploader(t, &fakeUploader{gitoid: "g"})
	file := writeSignedPolicyFile(t, t.TempDir(), 1)

	out, err := runCmd(t, PolicyPushCmd(), "-f", file, "-d", "x", "-t", "v1", "--platform-url", srv.URL)
	if err != nil {
		t.Fatalf("push: %v\n%s", err, out)
	}
	requireHintCarries(t, out, "cilock policy bind --definition ", hostilePolicyName)
	requireHintCarries(t, out, "--tag ", hostilePolicyName)
	requireHintCarries(t, out, "--product <id-or-name> --platform-url ", srv.URL)
}

func TestPolicyPush_PasskeyHintQuotesNameAndTag(t *testing.T) {
	srv := newPolicyTestServer(t, func(q string, _ map[string]any, w http.ResponseWriter) bool {
		switch {
		case strings.Contains(q, "CilockDsseByGitoid"):
			_, _ = io.WriteString(w, `{"data":{"dsses":{"edges":[{"node":{"id":"dsse-1"}}]}}}`)
		case strings.Contains(q, "CilockPolicyDefByName"):
			_, _ = io.WriteString(w, `{"data":{"policyDefinitions":{"edges":[]}}}`)
		case strings.Contains(q, "CilockCheckPolicyRelease"):
			_, _ = io.WriteString(w, passkeyCheckRefusalBody)
		default:
			return false
		}
		return true
	})
	stubSession(t, srv.URL)
	installFakeUploader(t, &fakeUploader{gitoid: "g"})
	file := writeSignedPolicyFile(t, t.TempDir(), 1)

	_, err := runCmd(t, PolicyPushCmd(), "-f", file, "-d", hostilePolicyName, "-t", hostilePolicyName, "--platform-url", srv.URL)
	if err == nil {
		t.Fatal("push must fail on a passkey refusal")
	}
	requireHintCarries(t, err.Error(), "cilock policy publish -f <policy source> -d ", hostilePolicyName)
	requireHintCarries(t, err.Error(), " -t ", hostilePolicyName)
}

// draft's publish hint carries the source path, which the operator chose and
// a checked-out repository may have named.
func TestPolicyDraft_PublishHintQuotesASourcePathWithAQuote(t *testing.T) {
	const hydrated = `{"expires":"2027-01-01T00:00:00Z"}`
	fake := newDraftFake(t, func(req draftReqWire) (int, draftRespWire) {
		return http.StatusOK, okHydration(req, hydrated)
	})
	stubSession(t, fake.URL)

	dir := t.TempDir()
	src, err := os.ReadFile(writeDraftSource(t, dir)) //nolint:gosec // test temp path
	if err != nil {
		t.Fatal(err)
	}
	hostile := filepath.Join(dir, "it's $(echo PWNED) `echo PWNED`.json")
	if err := os.WriteFile(hostile, src, 0o600); err != nil {
		t.Fatal(err)
	}

	stdout, err := runCmd(t, PolicyDraftCmd(), "-f", hostile, "-o", filepath.Join(dir, "out.json"), "--platform-url", fake.URL)
	if err != nil {
		t.Fatalf("draft: %v\n%s", err, stdout)
	}
	requireHintCarries(t, stdout, "cilock policy publish -f ", hostile)
}

func jsonString(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
