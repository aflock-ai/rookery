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
)

// passkeyRefusalBody is what the platform answers createPolicyRelease with
// when no passkey approval of the DSSE is on record (judge #24908: the
// presenter's PASSKEY_APPROVAL_REQUIRED refusal).
const passkeyRefusalBody = `{"errors":[{"message":"policy release has no passkey approval on record: publish the policy through the platform's passkey ceremony","path":["createPolicyRelease"],"extensions":{"code":"PASSKEY_APPROVAL_REQUIRED"}}],"data":null}`

// #24908: `cilock policy push` against a platform that enforces passkey
// approval (the default) must say what to run instead, by name, and must say
// what the refused push left behind, rather than end on "platform rejected
// request".
func TestPolicyPush_PasskeyRefusalNamesPolicyPublish(t *testing.T) {
	for _, tc := range []struct {
		name       string
		defExists  bool
		wantDefMsg string
	}{
		{"definition created by this push", false, `definition "evid-policy" (id def-new) was created by this push`},
		{"definition already existed", true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newPolicyTestServer(t, func(q string, _ map[string]any, w http.ResponseWriter) bool {
				switch {
				case strings.Contains(q, "CilockDsseByGitoid"):
					_, _ = io.WriteString(w, `{"data":{"dsses":{"edges":[{"node":{"id":"dsse-1"}}]}}}`)
				case strings.Contains(q, "CilockPolicyDefByName"):
					if tc.defExists {
						_, _ = io.WriteString(w, `{"data":{"policyDefinitions":{"edges":[{"node":{"id":"def-old","name":"evid-policy"}}]}}}`)
					} else {
						_, _ = io.WriteString(w, `{"data":{"policyDefinitions":{"edges":[]}}}`)
					}
				case strings.Contains(q, "CilockCreatePolicyDef"):
					_, _ = io.WriteString(w, `{"data":{"createPolicyDefinition":{"id":"def-new","name":"evid-policy"}}}`)
				case strings.Contains(q, "CilockCreatePolicyRelease"):
					_, _ = io.WriteString(w, passkeyRefusalBody)
				default:
					return false
				}
				return true
			})
			stubSession(t, srv.URL)
			installFakeUploader(t, &fakeUploader{gitoid: "g"})
			file := writeSignedPolicyFile(t, t.TempDir(), 1)

			out, err := runCmd(t, PolicyPushCmd(),
				"-f", file, "-d", "evid-policy", "-t", "v1.0.0", "--platform-url", srv.URL)
			if err == nil {
				t.Fatalf("push must fail when the platform refuses the release:\n%s", out)
			}
			msg := err.Error()
			for _, want := range []string{
				"passkey approval",
				"cilock policy publish -f <policy source> -d 'evid-policy' -t 'v1.0.0'",
			} {
				if !strings.Contains(msg, want) {
					t.Errorf("error does not contain %q:\n%s", want, msg)
				}
			}
			if strings.Contains(msg, "cilock login") {
				t.Errorf("a passkey refusal is not a scope denial; re-login cannot help:\n%s", msg)
			}
			if tc.wantDefMsg != "" && !strings.Contains(msg, tc.wantDefMsg) {
				t.Errorf("error does not say what the push left behind (%q):\n%s", tc.wantDefMsg, msg)
			}
			if tc.wantDefMsg == "" && strings.Contains(msg, "was created by this push") {
				t.Errorf("an existing definition was not created by this push:\n%s", msg)
			}
		})
	}
}

// Any other refusal of the release keeps its old, generic shape: only the
// typed code earns the publish hint.
func TestPolicyPush_OtherReleaseErrorGetsNoPublishHint(t *testing.T) {
	srv := newPolicyTestServer(t, func(q string, _ map[string]any, w http.ResponseWriter) bool {
		switch {
		case strings.Contains(q, "CilockDsseByGitoid"):
			_, _ = io.WriteString(w, `{"data":{"dsses":{"edges":[{"node":{"id":"dsse-1"}}]}}}`)
		case strings.Contains(q, "CilockPolicyDefByName"):
			_, _ = io.WriteString(w, `{"data":{"policyDefinitions":{"edges":[{"node":{"id":"def-1","name":"d"}}]}}}`)
		case strings.Contains(q, "CilockCreatePolicyRelease"):
			// The message mentions a passkey but carries no code: the hint
			// keys on the code, never on the prose.
			_, _ = io.WriteString(w, `{"errors":[{"message":"internal server error (correlation id: c1) passkey approval"}]}`)
		default:
			return false
		}
		return true
	})
	stubSession(t, srv.URL)
	installFakeUploader(t, &fakeUploader{gitoid: "g"})
	file := writeSignedPolicyFile(t, t.TempDir(), 1)

	_, err := runCmd(t, PolicyPushCmd(), "-f", file, "-d", "d", "-t", "v1", "--platform-url", srv.URL)
	if err == nil {
		t.Fatal("push must fail")
	}
	if strings.Contains(err.Error(), "cilock policy publish") {
		t.Errorf("an uncoded server fault must not be presented as a passkey refusal:\n%s", err)
	}
	if !strings.Contains(err.Error(), "correlation id: c1") {
		t.Errorf("the server's message must still reach the user:\n%s", err)
	}
}

// The bind remediations name the command that can publish today.
func TestPolicyBind_MissingTagNamesPolicyPublish(t *testing.T) {
	srv := newPolicyTestServer(t, func(q string, _ map[string]any, w http.ResponseWriter) bool {
		switch {
		case strings.Contains(q, "CilockPolicyDefByName"):
			_, _ = io.WriteString(w, `{"data":{"policyDefinitions":{"edges":[{"node":{"id":"def-1","name":"evid-policy"}}]}}}`)
			return true
		case strings.Contains(q, "CilockReleaseByTag"):
			_, _ = io.WriteString(w, `{"data":{"policyReleases":{"edges":[]}}}`)
			return true
		}
		return false
	})
	stubSession(t, srv.URL)

	_, err := runCmd(t, PolicyBindCmd(), "-d", "evid-policy", "-t", "v1.0.0", "--product", "svc", "--platform-url", srv.URL)
	if err == nil || !strings.Contains(err.Error(), "cilock policy publish") || strings.Contains(err.Error(), "cilock policy push") {
		t.Fatalf("want the missing-tag error to name `cilock policy publish`, got %v", err)
	}
}

func TestPolicyBind_MissingDefinitionNamesPolicyPublish(t *testing.T) {
	srv := newPolicyTestServer(t, func(q string, _ map[string]any, w http.ResponseWriter) bool {
		if strings.Contains(q, "CilockPolicyDefByName") {
			_, _ = io.WriteString(w, `{"data":{"policyDefinitions":{"edges":[]}}}`)
			return true
		}
		return false
	})
	stubSession(t, srv.URL)

	_, err := runCmd(t, PolicyBindCmd(), "-d", "ghost", "-t", "v1", "--product", "svc", "--platform-url", srv.URL)
	if err == nil || !strings.Contains(err.Error(), "cilock policy publish") || strings.Contains(err.Error(), "cilock policy push") {
		t.Fatalf("want the missing-definition error to name `cilock policy publish`, got %v", err)
	}
}
