// jade:ring local
//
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

package environment

import (
	"encoding/json"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The cilock-action harness (case cmd/url-credentials-in-evidence) signed a
// presigned S3 URL passed as an action input verbatim into the environment
// predicate: INPUT_CILOCK-BINARY-URL matches no sensitive key name, and the
// URL has no userinfo, so neither the key list nor URLCredentials touched it.
// The signature in its query is a bearer credential. Every capture mode runs,
// including the ones where the key list is off or the key is allowed by name.
func TestAttestRedactsCredentialsInURLQuery(t *testing.T) {
	env := []string{
		"INPUT_CILOCK-BINARY-URL=https://b.s3.amazonaws.com/x?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAQSECRETCRED%2F20261105%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Security-Token=qsecret-session&X-Amz-Signature=qsecret-sigv4",
		"ARTIFACT_URL=https://storage.googleapis.com/b/o?X-Goog-Credential=qsecret-gcs-cred&X-Goog-Signature=qsecret-gcs-sig",
		"BLOB_SAS=https://acct.blob.core.windows.net/c/b?sv=2022-11-02&sp=r&sig=qsecret-sas",
		"HOOK=curl -fsS https://hooks.example.com/x?api_key=qsecret-api&id=7 -o out",
		"BOTH=https://u:qsecret-userinfo@h.example.com/p?token=qsecret-both",
		"PLAIN_QUERY=https://example.com/search?q=hello&page=2",
	}
	secrets := []string{
		"AKIAQSECRETCRED", "qsecret-session", "qsecret-sigv4", "qsecret-gcs-cred", "qsecret-gcs-sig",
		"qsecret-sas", "qsecret-api", "qsecret-userinfo", "qsecret-both",
	}
	modes := []struct {
		name string
		opts []attestation.AttestationContextOption
	}{
		{"default", nil},
		{"filter mode", []attestation.AttestationContextOption{attestation.WithEnvFilterVarsEnabled()}},
		{"default key list disabled", []attestation.AttestationContextOption{attestation.WithEnvDisableDefaultSensitiveList()}},
		{"keys allowed by name", []attestation.AttestationContextOption{attestation.WithEnvExcludeKeys([]string{"INPUT_CILOCK-BINARY-URL", "ARTIFACT_URL", "BLOB_SAS", "HOOK", "BOTH"})}},
		{"capture allowlist", []attestation.AttestationContextOption{attestation.WithEnvCaptureAllowlist([]string{"INPUT_*", "ARTIFACT_URL", "BLOB_SAS", "HOOK", "BOTH", "PLAIN_QUERY"})}},
	}
	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			attestor := New(WithCustomEnv(func() []string { return env }))
			ctx, err := attestation.NewContext("env-query-credentials", []attestation.Attestor{attestor}, mode.opts...)
			require.NoError(t, err)
			require.NoError(t, attestor.Attest(ctx))
			predicate, err := json.Marshal(attestor)
			require.NoError(t, err)
			for _, secret := range secrets {
				assert.NotContains(t, string(predicate), secret, "signed predicate carries a credential")
			}
			assert.Equal(t,
				"https://b.s3.amazonaws.com/x?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=******&X-Amz-Security-Token=******&X-Amz-Signature=******",
				attestor.Variables["INPUT_CILOCK-BINARY-URL"])
			assert.Equal(t, "https://acct.blob.core.windows.net/c/b?sv=2022-11-02&sp=r&sig=******", attestor.Variables["BLOB_SAS"])
			assert.Equal(t, "curl -fsS https://hooks.example.com/x?api_key=******&id=7 -o out", attestor.Variables["HOOK"])
			assert.Equal(t, "https://******@h.example.com/p?token=******", attestor.Variables["BOTH"])
			assert.Equal(t, "https://example.com/search?q=hello&page=2", attestor.Variables["PLAIN_QUERY"])
		})
	}
}
