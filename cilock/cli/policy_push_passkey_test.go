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

// #24908, #25054: `cilock policy push` against a platform that enforces
// passkey approval (the default) must say what to run instead, by name and
// against the same platform, and must say what the refused push left behind.
// A platform with checkPolicyRelease refuses before any definition exists; one
// without it gets the old order, and the definition it created is named.
func TestPolicyPush_PasskeyRefusalNamesPolicyPublish(t *testing.T) {
	for _, tc := range []struct {
		name       string
		defExists  bool
		checkBody  string // "" = the platform predates checkPolicyRelease
		wantCheck  bool
		wantCreate bool
		wantLeft   string
	}{
		{"refused by the check: nothing is created", false, passkeyCheckRefusalBody, true, false,
			"nothing else was created or changed"},
		{"platform without the check: the created definition is named", false, "", true, true,
			`definition "evid-policy" (id def-new) was created by this push`},
		{"definition already existed: no check is needed", true, passkeyCheckRefusalBody, false, false,
			"nothing else was created or changed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var checked, createdDef bool
			srv := newPolicyTestServer(t, func(q string, vars map[string]any, w http.ResponseWriter) bool {
				switch {
				case strings.Contains(q, "CilockDsseByGitoid"):
					_, _ = io.WriteString(w, `{"data":{"dsses":{"edges":[{"node":{"id":"dsse-1"}}]}}}`)
				case strings.Contains(q, "CilockPolicyDefByName"):
					if tc.defExists {
						_, _ = io.WriteString(w, `{"data":{"policyDefinitions":{"edges":[{"node":{"id":"def-old","name":"evid-policy"}}]}}}`)
					} else {
						_, _ = io.WriteString(w, `{"data":{"policyDefinitions":{"edges":[]}}}`)
					}
				case strings.Contains(q, "CilockCheckPolicyRelease"):
					checked = true
					if vars["dsseID"] != "dsse-1" || vars["tenantID"] == nil {
						t.Errorf("the check must name the uploaded DSSE and the tenant, got %v", vars)
					}
					if tc.checkBody == "" {
						w.WriteHeader(http.StatusUnprocessableEntity)
						_, _ = io.WriteString(w, unknownCheckFieldBody)
					} else {
						_, _ = io.WriteString(w, tc.checkBody)
					}
				case strings.Contains(q, "CilockCreatePolicyDef"):
					createdDef = true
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
				"cilock policy publish -f <policy source> -d 'evid-policy' -t 'v1.0.0' --platform-url " + shellQuote(srv.URL),
				tc.wantLeft,
			} {
				if !strings.Contains(msg, want) {
					t.Errorf("error does not contain %q:\n%s", want, msg)
				}
			}
			if strings.Contains(msg, "cilock login") {
				t.Errorf("a passkey refusal is not a scope denial; re-login cannot help:\n%s", msg)
			}
			if checked != tc.wantCheck {
				t.Errorf("checkPolicyRelease asked = %v, want %v", checked, tc.wantCheck)
			}
			if createdDef != tc.wantCreate {
				t.Errorf("createPolicyDefinition called = %v, want %v", createdDef, tc.wantCreate)
			}
		})
	}
}

// passkeyCheckRefusalBody is checkPolicyRelease refusing with the code
// createPolicyRelease uses.
const passkeyCheckRefusalBody = `{"errors":[{"message":"policy release has no passkey approval on record","path":["checkPolicyRelease"],"extensions":{"code":"PASSKEY_APPROVAL_REQUIRED"}}],"data":null}`

// unknownCheckFieldBody is what gqlgen answers (with 422) on a platform that
// predates checkPolicyRelease.
const unknownCheckFieldBody = `{"errors":[{"message":"Cannot query field \"checkPolicyRelease\" on type \"Query\".","locations":[{"line":2,"column":3}],"extensions":{"code":"GRAPHQL_VALIDATION_FAILED"}}],"data":null}`

// Any refusal the check returns stops the push before a definition exists,
// and the platform's own message reaches the user.
func TestPolicyPush_CheckRefusalCreatesNoDefinition(t *testing.T) {
	var createdDef bool
	srv := newPolicyTestServer(t, func(q string, _ map[string]any, w http.ResponseWriter) bool {
		switch {
		case strings.Contains(q, "CilockDsseByGitoid"):
			_, _ = io.WriteString(w, `{"data":{"dsses":{"edges":[{"node":{"id":"dsse-1"}}]}}}`)
		case strings.Contains(q, "CilockPolicyDefByName"):
			_, _ = io.WriteString(w, `{"data":{"policyDefinitions":{"edges":[]}}}`)
		case strings.Contains(q, "CilockCheckPolicyRelease"):
			_, _ = io.WriteString(w, `{"errors":[{"message":"DSSE has payload type \"x\", not a policy envelope"}],"data":null}`)
		case strings.Contains(q, "CilockCreatePolicyDef"), strings.Contains(q, "CilockCreatePolicyRelease"):
			createdDef = true
			_, _ = io.WriteString(w, `{"data":{}}`)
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
		t.Fatal("push must fail when the check refuses")
	}
	if createdDef {
		t.Error("a refused check must create nothing")
	}
	for _, want := range []string{`definition "d" was not created`, "not a policy envelope"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not contain %q:\n%s", want, err)
		}
	}
}

// judge #25106: the unknown-field error beside another refusal is not "this
// platform predates the check". The code read is the first error's, and the
// message search spans all of them, so falling back here would let push
// create a definition the platform already said it would not release.
func TestPolicyPush_UnknownCheckFieldBesideARefusalCreatesNoDefinition(t *testing.T) {
	const mixed = `{"errors":[` +
		`{"message":"Cannot query field \"checkPolicyRelease\" on type \"Query\".","extensions":{"code":"GRAPHQL_VALIDATION_FAILED"}},` +
		`{"message":"tenant is suspended","extensions":{"code":"FORBIDDEN"}}],"data":null}`
	for _, status := range []int{http.StatusOK, http.StatusUnprocessableEntity} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var createdDef bool
			srv := newPolicyTestServer(t, func(q string, _ map[string]any, w http.ResponseWriter) bool {
				switch {
				case strings.Contains(q, "CilockDsseByGitoid"):
					_, _ = io.WriteString(w, `{"data":{"dsses":{"edges":[{"node":{"id":"dsse-1"}}]}}}`)
				case strings.Contains(q, "CilockPolicyDefByName"):
					_, _ = io.WriteString(w, `{"data":{"policyDefinitions":{"edges":[]}}}`)
				case strings.Contains(q, "CilockCheckPolicyRelease"):
					w.WriteHeader(status)
					_, _ = io.WriteString(w, mixed)
				case strings.Contains(q, "CilockCreatePolicyDef"), strings.Contains(q, "CilockCreatePolicyRelease"):
					createdDef = true
					_, _ = io.WriteString(w, `{"data":{}}`)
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
				t.Fatal("push must fail when the check carries a refusal")
			}
			if createdDef {
				t.Error("an unknown-field error beside a refusal must create nothing")
			}
			for _, want := range []string{`definition "d" was not created`, "tenant is suspended"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error does not contain %q:\n%s", want, err)
				}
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

// Only an unknown checkPolicyRelease field reads as "this platform predates
// the check". Any other validation failure of the check is a refusal, and the
// push creates nothing.
func TestPolicyPush_OtherCheckValidationFailureCreatesNothing(t *testing.T) {
	var created bool
	srv := newPolicyTestServer(t, func(q string, _ map[string]any, w http.ResponseWriter) bool {
		switch {
		case strings.Contains(q, "CilockDsseByGitoid"):
			_, _ = io.WriteString(w, `{"data":{"dsses":{"edges":[{"node":{"id":"dsse-1"}}]}}}`)
		case strings.Contains(q, "CilockPolicyDefByName"):
			_, _ = io.WriteString(w, `{"data":{"policyDefinitions":{"edges":[]}}}`)
		case strings.Contains(q, "CilockCheckPolicyRelease"):
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = io.WriteString(w, `{"errors":[{"message":"Variable \"$dsseID\" got invalid value","extensions":{"code":"GRAPHQL_VALIDATION_FAILED"}}],"data":null}`)
		case strings.Contains(q, "CilockCreatePolicyDef"), strings.Contains(q, "CilockCreatePolicyRelease"):
			created = true
			_, _ = io.WriteString(w, `{"data":{}}`)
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
		t.Fatal("push must fail when the check fails validation for another reason")
	}
	if created {
		t.Error("a check that failed for any reason but an unknown field must create nothing")
	}
	if !strings.Contains(err.Error(), "invalid value") {
		t.Errorf("the platform's message must reach the user:\n%s", err)
	}
}

// The check passed, then the release failed for a reason the check could not
// see: the error names the definition this push created.
func TestPolicyPush_ReleaseFailureAfterCheckNamesCreatedDefinition(t *testing.T) {
	srv := newPolicyTestServer(t, func(q string, _ map[string]any, w http.ResponseWriter) bool {
		switch {
		case strings.Contains(q, "CilockDsseByGitoid"):
			_, _ = io.WriteString(w, `{"data":{"dsses":{"edges":[{"node":{"id":"dsse-1"}}]}}}`)
		case strings.Contains(q, "CilockPolicyDefByName"):
			_, _ = io.WriteString(w, `{"data":{"policyDefinitions":{"edges":[]}}}`)
		case strings.Contains(q, "CilockCheckPolicyRelease"):
			_, _ = io.WriteString(w, `{"data":{"checkPolicyRelease":true}}`)
		case strings.Contains(q, "CilockCreatePolicyDef"):
			_, _ = io.WriteString(w, `{"data":{"createPolicyDefinition":{"id":"def-new","name":"d"}}}`)
		case strings.Contains(q, "CilockCreatePolicyRelease"):
			_, _ = io.WriteString(w, `{"errors":[{"message":"internal server error (correlation id: c2)"}]}`)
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
		t.Fatal("push must fail when the release fails")
	}
	for _, want := range []string{"correlation id: c2", `definition "d" (id def-new) was created by this push`} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not contain %q:\n%s", want, err)
		}
	}
}
