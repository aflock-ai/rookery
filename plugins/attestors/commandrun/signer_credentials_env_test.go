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

// jade:ring local

package commandrun

import (
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
)

func signerCredTestEnv(t *testing.T) {
	t.Helper()
	for _, n := range attestation.SignerCredentialEnvVars() {
		t.Setenv(n, "signer-cred-"+n)
	}
	t.Setenv("AWS_REGION", "us-east-1")
}

// A KMS or Vault signer reads its credential from cilock's environment. A
// wrapped build that inherits AWS_* from configure-aws-credentials, or
// VAULT_TOKEN, can call kms:Sign (or Vault transit) itself and sign anything
// as the build. With the signer configured, the child must not see them.
func TestWrappedStepDoesNotSeeSignerCredentialsWhenWithheld(t *testing.T) {
	signerCredTestEnv(t)
	rc, seen := childEnvNames(t, WithWithholdSignerCredentials(true))

	for _, n := range attestation.SignerCredentialEnvVars() {
		if seen[n] {
			t.Errorf("wrapped step saw %s with a credentialed signer configured", n)
		}
		if os.Getenv(n) == "" {
			t.Errorf("parent lost %s: the signer can no longer authenticate", n)
		}
	}
	if !seen["AWS_REGION"] {
		t.Error("AWS_REGION was withheld; it is not a credential")
	}

	got := rc.ChildEnv()
	if got == nil || got.SignerCredentials != attestation.ChildEnvSignerCredentialsWithheld {
		t.Fatalf("ChildEnv() = %+v, want signerCredentials=%q", got, attestation.ChildEnvSignerCredentialsWithheld)
	}
	for _, n := range attestation.SignerCredentialEnvVars() {
		if !slices.Contains(got.Scrubbed, n) {
			t.Errorf("record does not name %s as withheld", n)
		}
	}

	body, err := json.Marshal(rc)
	if err != nil {
		t.Fatal(err)
	}
	var raw struct {
		Meta struct {
			ChildEnv *V02ChildEnv `json:"childEnv"`
		} `json:"_meta"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatal(err)
	}
	if raw.Meta.ChildEnv == nil || raw.Meta.ChildEnv.SignerCredentials != attestation.ChildEnvSignerCredentialsWithheld {
		t.Fatalf("signed _meta.childEnv = %+v, want signerCredentials=%q", raw.Meta.ChildEnv, attestation.ChildEnvSignerCredentialsWithheld)
	}
}

// Without a credentialed signer nothing changes: a build that needs AWS
// (deploy, S3 cache) keeps its credentials, and the record does not claim a
// withhold that did not happen.
func TestSignerCredentialsPassThroughByDefault(t *testing.T) {
	signerCredTestEnv(t)
	rc, seen := childEnvNames(t)

	for _, n := range attestation.SignerCredentialEnvVars() {
		if !seen[n] {
			t.Errorf("%s withheld with no credentialed signer configured", n)
		}
	}
	if got := rc.ChildEnv(); got == nil || got.SignerCredentials != "" {
		t.Fatalf("ChildEnv() = %+v, want no signerCredentials claim", got)
	}
}
