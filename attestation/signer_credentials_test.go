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

package attestation

import (
	"slices"
	"testing"
)

func TestWithholdSignerCredentialsRemovesThemAndSaysSo(t *testing.T) {
	names := SignerCredentialEnvVars()
	base := make([]string, 0, 3+len(names))
	base = append(base, "PATH=/usr/bin", "AWS_REGION=us-east-1", "VAULT_ADDR=https://vault")
	for _, n := range names {
		base = append(base, n+"=x")
	}
	env, rec := ChildEnviron(base, false)
	env = WithholdSignerCredentials(env, rec)

	for _, n := range SignerCredentialEnvVars() {
		if slices.ContainsFunc(env, func(kv string) bool { return kv == n+"=x" }) {
			t.Errorf("%s reached the child: it can call the signer's key", n)
		}
		if !slices.Contains(rec.Scrubbed, n) {
			t.Errorf("record does not name %s as withheld: %v", n, rec.Scrubbed)
		}
	}
	for _, keep := range []string{"PATH=/usr/bin", "AWS_REGION=us-east-1", "VAULT_ADDR=https://vault"} {
		if !slices.Contains(env, keep) {
			t.Errorf("%s was withheld; only credentials should be", keep)
		}
	}
	if rec.SignerCredentials != ChildEnvSignerCredentialsWithheld {
		t.Errorf("SignerCredentials = %q, want %q", rec.SignerCredentials, ChildEnvSignerCredentialsWithheld)
	}
	if !slices.IsSorted(rec.Scrubbed) {
		t.Errorf("Scrubbed not sorted: %v", rec.Scrubbed)
	}
}

// The list must cover what aws-actions/configure-aws-credentials exports and
// what the AWS SDK default chain reads from the environment, plus Vault's token.
func TestSignerCredentialEnvVarsCoverTheAWSChainAndVault(t *testing.T) {
	for _, n := range []string{
		"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE",
		"AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN",
		"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI",
		"VAULT_TOKEN",
	} {
		if !slices.Contains(SignerCredentialEnvVars(), n) {
			t.Errorf("%s is not withheld", n)
		}
	}
}

// Merge must not claim the credentials were withheld for a step when one of
// its parts did not withhold them.
func TestMergeKeepsWithheldOnlyWhenEveryPartWithheld(t *testing.T) {
	withheld := func() *ChildEnvRecord {
		_, r := ChildEnviron(nil, false)
		WithholdSignerCredentials(nil, r)
		return r
	}
	_, plain := ChildEnviron(nil, false)

	if got := withheld().Merge(withheld()); got.SignerCredentials != ChildEnvSignerCredentialsWithheld {
		t.Errorf("withheld+withheld = %q", got.SignerCredentials)
	}
	if got := withheld().Merge(plain); got.SignerCredentials != "" {
		t.Errorf("withheld+not = %q, want empty", got.SignerCredentials)
	}
	_, plain2 := ChildEnviron(nil, false)
	if got := plain2.Merge(withheld()); got.SignerCredentials != "" {
		t.Errorf("not+withheld = %q, want empty", got.SignerCredentials)
	}
}
