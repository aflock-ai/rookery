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
	"io"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"
)

// terminalHostileName is a stored definition name or tag that drives the
// operator's terminal when printed raw (judge #25106): an OSC window-title
// write ended by BEL, a CSI clear-screen, a CR that overwrites the line, a
// NUL, and the 8-bit CSI as a lone byte.
const terminalHostileName = "n\x1b]0;owned\x07\x1b[2J\rok\x00\x9b"

// requireNoTerminalControl fails when text would reach a terminal as anything
// but printable text and the message's own line breaks.
func requireNoTerminalControl(t *testing.T, what, text string) {
	t.Helper()
	if !utf8.ValidString(text) {
		t.Errorf("%s is not valid UTF-8, so a stray byte can be an 8-bit control:\n%q", what, text)
	}
	for _, r := range text {
		if r == '\n' || r == '\t' {
			continue
		}
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			t.Errorf("%s carries control %U raw:\n%q", what, r, text)
			return
		}
	}
}

func TestPolicyBind_HintsEscapeTerminalControl(t *testing.T) {
	for _, tc := range []struct {
		name    string
		defBody string
		args    []string
	}{
		{"missing definition", `{"data":{"policyDefinitions":{"edges":[]}}}`,
			[]string{"-d", terminalHostileName, "-t", "v1"}},
		{"missing tag", `{"data":{"policyDefinitions":{"edges":[{"node":{"id":"def-1","name":` + jsonString(t, terminalHostileName) + `}}]}}}`,
			[]string{"-d", "x", "-t", terminalHostileName}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newPolicyTestServer(t, func(q string, _ map[string]any, w http.ResponseWriter) bool {
				switch {
				case strings.Contains(q, "CilockPolicyDefByName"):
					_, _ = io.WriteString(w, tc.defBody)
				case strings.Contains(q, "CilockReleaseByTag"):
					_, _ = io.WriteString(w, `{"data":{"policyReleases":{"edges":[]}}}`)
				default:
					return false
				}
				return true
			})
			stubSession(t, srv.URL)
			_, err := runCmd(t, PolicyBindCmd(), append(tc.args, "--product", "svc", "--platform-url", srv.URL)...)
			if err == nil {
				t.Fatal("bind must fail")
			}
			if !strings.Contains(err.Error(), "cilock policy publish") {
				t.Fatalf("the hint is gone, so this test proves nothing:\n%s", err)
			}
			requireNoTerminalControl(t, "the bind hint", err.Error())
		})
	}
}

func TestPolicyPush_HintsEscapeTerminalControl(t *testing.T) {
	t.Run("passkey refusal", func(t *testing.T) {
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
		_, err := runCmd(t, PolicyPushCmd(), "-f", file, "-d", terminalHostileName, "-t", terminalHostileName, "--platform-url", srv.URL)
		if err == nil || !strings.Contains(err.Error(), "cilock policy publish") {
			t.Fatalf("want the passkey hint, got %v", err)
		}
		requireNoTerminalControl(t, "the passkey hint", err.Error())
	})
	t.Run("bind next step", func(t *testing.T) {
		srv := newPolicyTestServer(t, func(q string, _ map[string]any, w http.ResponseWriter) bool {
			switch {
			case strings.Contains(q, "CilockDsseByGitoid"):
				_, _ = io.WriteString(w, `{"data":{"dsses":{"edges":[{"node":{"id":"dsse-1"}}]}}}`)
			case strings.Contains(q, "CilockPolicyDefByName"):
				_, _ = io.WriteString(w, `{"data":{"policyDefinitions":{"edges":[{"node":{"id":"def-1","name":`+jsonString(t, terminalHostileName)+`}}]}}}`)
			case strings.Contains(q, "CilockCreatePolicyRelease"):
				_, _ = io.WriteString(w, `{"data":{"createPolicyRelease":{"id":"rel-1","tag":`+jsonString(t, terminalHostileName)+`}}}`)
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
		_, hint, ok := strings.Cut(out, "Bind it to a product with:")
		if !ok {
			t.Fatalf("no bind hint in:\n%s", out)
		}
		requireNoTerminalControl(t, "the bind hint", hint)
	})
}
