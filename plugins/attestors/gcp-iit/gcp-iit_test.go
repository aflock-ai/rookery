// Copyright 2025 The Witness Contributors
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

package gcpiit

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/plugins/attestors/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNew(t *testing.T) {
	a := New()
	require.NotNil(t, a)
	assert.Equal(t, Name, a.Name())
	assert.Equal(t, Type, a.Type())
	assert.Equal(t, RunType, a.RunType())
}

func TestConstants(t *testing.T) {
	assert.Equal(t, "gcp-iit", Name)
	assert.Equal(t, "https://aflock.ai/attestations/gcp-iit/v0.1", Type)
	assert.Equal(t, attestation.PreMaterialRunType, RunType)
}

func TestSchema(t *testing.T) {
	a := New()
	schema := a.Schema()
	assert.NotNil(t, schema)
}

func TestErrNotGCPIIT(t *testing.T) {
	err := ErrNotGCPIIT{}
	assert.Equal(t, "not a GCP IIT JWT", err.Error())
	assert.Implements(t, (*error)(nil), err)
}

func TestAttestorInterfaces(t *testing.T) {
	a := New()
	assert.Implements(t, (*attestation.Attestor)(nil), a)
	assert.Implements(t, (*attestation.Subjecter)(nil), a)
}

func TestSubjects(t *testing.T) {
	a := &Attestor{
		InstanceID:       "i-1234567890abcdef0",
		InstanceHostname: "my-instance.us-central1-a.c.my-project.internal",
		ProjectID:        "my-project-123",
		ProjectNumber:    "123456789",
		ClusterUID:       "cluster-uid-abc",
	}

	subjects := a.Subjects()
	assert.NotNil(t, subjects)
	assert.Len(t, subjects, 5)

	expectedPrefixes := []string{
		"instanceid:i-1234567890abcdef0",
		"instancename:my-instance.us-central1-a.c.my-project.internal",
		"projectid:my-project-123",
		"projectnumber:123456789",
		"clusteruid:cluster-uid-abc",
	}
	for _, prefix := range expectedPrefixes {
		_, ok := subjects[prefix]
		assert.True(t, ok, "Expected subject not found: %s", prefix)
	}
}

func TestSubjectsEmpty(t *testing.T) {
	a := &Attestor{}
	subjects := a.Subjects()
	assert.NotNil(t, subjects)
	// Empty fields still produce subjects with empty string digests
	assert.Len(t, subjects, 5)
}

func TestIdentityTokenURL(t *testing.T) {
	tests := []struct {
		name           string
		host           string
		serviceAccount string
		wantContains   []string
	}{
		{
			name:           "default service account",
			host:           "metadata.google.internal",
			serviceAccount: "default",
			wantContains: []string{
				"http://metadata.google.internal",
				"/computeMetadata/v1/instance/service-accounts/default/identity",
				"audience=witness-node-attestor",
				"format=full",
			},
		},
		{
			name:           "custom service account",
			host:           "custom-host",
			serviceAccount: "my-sa@project.iam.gserviceaccount.com",
			wantContains: []string{
				"http://custom-host",
				"my-sa@project.iam.gserviceaccount.com",
				"audience=witness-node-attestor",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := identityTokenURL(tt.host, tt.serviceAccount)
			for _, want := range tt.wantContains {
				assert.Contains(t, got, want)
			}
		})
	}
}

func TestParseJWTProjectInfo(t *testing.T) {
	tests := []struct {
		name       string
		claims     map[string]interface{}
		wantID     string
		wantName   string
		wantErr    bool
		errContain string
	}{
		{
			name: "valid email claim",
			claims: map[string]interface{}{
				"email": "sa@my-project-123456.iam.gserviceaccount.com",
			},
			wantID:   "123456",
			wantName: "my-project",
		},
		{
			name: "single segment project",
			claims: map[string]interface{}{
				"email": "sa@projectname-789.iam.gserviceaccount.com",
			},
			wantID:   "789",
			wantName: "projectname",
		},
		{
			name:       "no email claim",
			claims:     map[string]interface{}{},
			wantErr:    true,
			errContain: "unable to find email claim",
		},
		{
			name: "nil email claim",
			claims: map[string]interface{}{
				"email": nil,
			},
			wantErr:    true,
			errContain: "unable to find email claim",
		},
		{
			name: "email without @",
			claims: map[string]interface{}{
				"email": "invalid-email",
			},
			wantErr:    true,
			errContain: "unable to parse email",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			jwtAttestor := jwt.New()
			jwtAttestor.Claims = tt.claims

			gotID, gotName, err := parseJWTProjectInfo(jwtAttestor)
			if tt.wantErr {
				assert.Error(t, err)
				if tt.errContain != "" {
					assert.Contains(t, err.Error(), tt.errContain)
				}
			} else {
				require.NoError(t, err)
				assert.Equal(t, tt.wantID, gotID)
				assert.Equal(t, tt.wantName, gotName)
			}
		})
	}
}

func TestAttestFailsOutsideGCP(t *testing.T) {
	// Attest should fail when not running on GCP (can't reach metadata server).
	// The unreachable server is a loopback port nothing listens on, not the
	// real metadata.google.internal, which the egress guard caught (#12318).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Setenv("GCE_METADATA_HOST", ln.Addr().String())
	require.NoError(t, ln.Close())

	a := New()
	ctx, err := attestation.NewContext("test", []attestation.Attestor{})
	require.NoError(t, err)

	err = a.Attest(ctx)
	assert.Error(t, err, "Attest should fail when GCP metadata server is unreachable")
}

// A real GCE identity token (testdata/fixtures/gce-vm, minted on a VM) nests
// the instance claims under google.compute_engine, with project_number and
// instance_creation_timestamp as JSON numbers. Reading them from the google
// claim itself left every field, and so every subject, empty.
func TestAttestReadsComputeEngineClaimsFromARealToken(t *testing.T) {
	token, err := os.ReadFile("testdata/fixtures/gce-vm/identity-token")
	require.NoError(t, err)
	jwks, err := os.ReadFile("testdata/fixtures/gce-vm/gcp-jwks.json")
	require.NoError(t, err)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/jwks" {
			_, _ = w.Write(jwks)
			return
		}
		_, _ = w.Write(token)
	}))
	defer srv.Close()
	t.Setenv("GCE_METADATA_HOST", srv.URL)
	t.Setenv("WITNESS_GCP_JWKS_URL", srv.URL+"/jwks")

	a := New()
	ctx, err := attestation.NewContext("test", []attestation.Attestor{})
	require.NoError(t, err)
	require.NoError(t, a.Attest(ctx))

	// The expectations come from the token's own google.compute_engine claim,
	// not from literals, so the test names no real project or host.
	parts := strings.Split(strings.TrimSpace(string(token)), ".")
	require.Len(t, parts, 3)
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var claims struct {
		Google struct {
			ComputeEngine map[string]interface{} `json:"compute_engine"`
		} `json:"google"`
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	require.NoError(t, dec.Decode(&claims))
	for field, got := range map[string]string{
		"project_id":                  a.ProjectID,
		"project_number":              a.ProjectNumber,
		"zone":                        a.InstanceZone,
		"instance_id":                 a.InstanceID,
		"instance_name":               a.InstanceHostname,
		"instance_creation_timestamp": a.InstanceCreationTimestamp,
	} {
		v, ok := claims.Google.ComputeEngine[field]
		require.True(t, ok, "token has no google.compute_engine.%s", field)
		want := fmt.Sprint(v)
		require.NotEmpty(t, want, field)
		assert.Equal(t, want, got, field)
	}
}

// With licenses=TRUE the token lists license IDs as google.compute_engine.license_id.
func TestGoogleClaimLicenseIDs(t *testing.T) {
	a := New()
	a.setFromGoogleClaim(map[string]interface{}{
		"compute_engine": map[string]interface{}{"license_id": []interface{}{"1000201"}},
	})
	assert.Equal(t, []string{"1000201"}, a.LicenceID)
}
