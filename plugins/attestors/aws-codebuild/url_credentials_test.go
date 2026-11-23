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

package aws_codebuild

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// CODEBUILD_SOURCE_REPO_URL is recorded as it is read. A source configured
// with a token in the clone URL puts that token here, and the environment
// attestor already redacts it from the same variable.
func TestAttestRedactsSourceRepoCredentials(t *testing.T) {
	const secret = "ghp_codebuild-url-token-1234"
	isolateAWSCredentials(t)
	t.Setenv(envCodeBuildBuildID, "project:build-id-123")
	t.Setenv(envCodeBuildSourceRepo, "https://"+secret+"@github.com/example/repo.git")

	a := New()
	ctx, err := attestation.NewContext("test", []attestation.Attestor{a})
	require.NoError(t, err)
	require.NoError(t, a.Attest(ctx))

	assert.Equal(t, "https://******@github.com/example/repo.git", a.BuildInfo.SourceRepo)
	predicate, err := json.Marshal(a)
	require.NoError(t, err)
	assert.NotContains(t, string(predicate), secret, "signed predicate carries a credential")
}

// The build-details lookup is an HTTP request the SDK makes, and its error is
// logged. net/http's error quotes a redirect's Location and an endpoint's
// username; the SDK today follows no redirect and drops the endpoint's
// userinfo, and redact.HTTPError keeps the error clean if either changes.
func TestBuildDetailsErrorCarriesNoURLCredential(t *testing.T) {
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	endpoints := make([]string, 1, 3)
	endpoints[0] = strings.Replace(closed.URL, "http://", "http://glpat-p14secret@", 1)
	for _, location := range []string{"http://ci:p14secret-redirect@host:bad/", endpoints[0] + "/"} {
		redirect := httptest.NewServer(http.RedirectHandler(location, http.StatusTemporaryRedirect))
		defer redirect.Close()
		endpoints = append(endpoints, redirect.URL)
	}
	for _, endpoint := range endpoints {
		a := &Attestor{BuildInfo: BuildInfo{BuildID: "project:build-1"}, awsConfig: aws.Config{
			Region: "us-east-1", BaseEndpoint: aws.String(endpoint), Retryer: func() aws.Retryer { return aws.NopRetryer{} },
			Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
				return aws.Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "example"}, nil
			}),
		}}
		err := a.getBuildDetails()
		require.Error(t, err)
		for e := err; e != nil; e = errors.Unwrap(e) {
			assert.NotContains(t, e.Error(), "p14secret", "endpoint %s", endpoint)
		}
	}
}

// isolateAWSCredentials keeps the build-details lookup off any real AWS
// account on the machine and off the network: no shared config or
// credentials, no static keys, and no EC2 instance-metadata fallback. With
// none of them the SDK fails to find credentials locally instead of asking
// 169.254.169.254, which the egress guard caught (#12318). Call it before
// New(), which loads the configuration.
func isolateAWSCredentials(t *testing.T) {
	t.Helper()
	missing := t.TempDir() + "/missing"
	t.Setenv("AWS_CONFIG_FILE", missing)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", missing)
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
}

// BatchGetBuilds takes the build ID as CODEBUILD_BUILD_ID spells it,
// <project>:<uuid> (the AWS CLI reference example: batch-get-builds --ids
// codebuild-demo-project:e9c4f4df-...). The uuid alone names no build.
func TestBuildDetailsAsksForTheFullBuildID(t *testing.T) {
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			IDs []string `json:"ids"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		asked = in.IDs
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		_, _ = w.Write([]byte(`{"builds":[{"id":"my-project:0b1c2d3e"}]}`))
	}))
	defer srv.Close()
	a := &Attestor{BuildInfo: BuildInfo{BuildID: "my-project:0b1c2d3e"}, awsConfig: aws.Config{
		Region: "us-east-1", BaseEndpoint: aws.String(srv.URL), Retryer: func() aws.Retryer { return aws.NopRetryer{} },
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "example"}, nil
		}),
	}}
	require.NoError(t, a.getBuildDetails())
	assert.Equal(t, []string{"my-project:0b1c2d3e"}, asked)
}
