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

package attestation

import (
	"slices"
	"strings"
)

// signerCredentialEnvVars are the environment credentials a KMS or Vault
// signer authenticates with. A wrapped build that inherits them can ask the
// same key to sign whatever it likes, which is the build signing its own
// provenance. aws-actions/configure-aws-credentials exports the AWS ones to
// GITHUB_ENV, so every later step has them.
//
//   - AWS_*: what the AWS SDK default chain reads from the environment
//     (static keys, session token, profile, web identity, ECS/EKS container
//     credentials), plus the legacy AWS_SECURITY_TOKEN and AWS_DEFAULT_PROFILE
//     names older SDKs and the CLI read.
//   - VAULT_TOKEN: the token the hashivault:// KMS provider reads when no
//     token file is given.
//
// Only the environment is covered. A credential the step can reach another
// way (~/.aws files, a web identity token file still on disk, EC2 instance
// metadata, GCP or Azure credentials) is not withheld by this.
var signerCredentialEnvVars = []string{
	"AWS_ACCESS_KEY_ID",
	"AWS_SECRET_ACCESS_KEY",
	"AWS_SESSION_TOKEN",
	"AWS_SECURITY_TOKEN",
	"AWS_PROFILE",
	"AWS_DEFAULT_PROFILE",
	"AWS_WEB_IDENTITY_TOKEN_FILE",
	"AWS_ROLE_ARN",
	"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
	"AWS_CONTAINER_CREDENTIALS_FULL_URI",
	"AWS_CONTAINER_AUTHORIZATION_TOKEN",
	"AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
	"VAULT_TOKEN",
}

// SignerCredentialEnvVars returns the names WithholdSignerCredentials removes.
func SignerCredentialEnvVars() []string {
	return slices.Clone(signerCredentialEnvVars)
}

// ChildEnvSignerCredentialsWithheld is ChildEnvRecord.SignerCredentials when
// the wrapped step ran without SignerCredentialEnvVars. Empty means they were
// passed through, as they were before this field existed.
const ChildEnvSignerCredentialsWithheld = "withheld"

// WithholdSignerCredentials returns env without SignerCredentialEnvVars and
// records that on rec: SignerCredentials is set and the names actually
// removed join rec.Scrubbed. Call it on the wrapped step's environment when
// the run signs with a KMS or Vault signer; cilock's own environment is not
// touched, so the signer still authenticates.
func WithholdSignerCredentials(env []string, rec *ChildEnvRecord) []string {
	kept := make([]string, 0, len(env))
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		if slices.ContainsFunc(signerCredentialEnvVars, func(n string) bool { return envNameEqual(n, name) }) {
			if !slices.Contains(rec.Scrubbed, name) {
				rec.Scrubbed = append(rec.Scrubbed, name)
			}
			continue
		}
		kept = append(kept, kv)
	}
	slices.Sort(rec.Scrubbed)
	rec.SignerCredentials = ChildEnvSignerCredentialsWithheld
	return kept
}
