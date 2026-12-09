// jade:ring local

// Copyright 2026 The Rookery Contributors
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

package secretscan

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestGitLabCIIdentifiersAreNotSecretsButGitLabCredentialsAre: found running
// `cilock run --step build -a cred-leak` in a clean GitLab CE 19.4.11 job on a
// shell-executor runner 19.4.6 (2026-12-09). The scan reported
// witness-env-value-CI-RUNNER-SHORT-TOKEN in the command-run attestation of
// every job, because the runner builds in
// <builds_dir>/<CI_RUNNER_SHORT_TOKEN>/<CI_CONCURRENT_ID>/<project path>, so
// the short token is part of the working directory, and *TOKEN* made its value
// a match rule. A policy requiring no findings failed every clean build.
//
// The environment below is that job's, with every value replaced by a fake of
// the same shape. GitLab documents CI_RUNNER_SHORT_TOKEN as the runner's
// authentication token prefix, a public identifier shown in job logs and the
// runner list; CI_COMMIT_AUTHOR is "Name <email>"; CI_PROJECT_PATH_SLUG is the
// project path. The GitLab credentials in the same job must still be found.
func TestGitLabCIIdentifiersAreNotSecretsButGitLabCredentialsAre(t *testing.T) {
	identifiers := map[string]string{
		"CI_RUNNER_SHORT_TOKEN": "Rk7xQ2mNz",
		"CI_COMMIT_AUTHOR":      "Demo Developer <demo.developer@example.invalid>",
		"CI_PROJECT_PATH_SLUG":  "courts-demo-case-systems-filing-portal",
		// No sensitive glob names these; pinned so a future glob cannot turn
		// a job or runner number into a leak either.
		"CI_RUNNER_ID":  "100000001",
		"CI_JOB_ID":     "200000002",
		"CI_PROJECT_ID": "300000003",
	}
	secrets := map[string]string{
		"CI_JOB_TOKEN":                 "glcbt-64_fakeJobTokenValue000000000001",
		"CI_JOB_JWT":                   "eyJhbGciOiJSUzI1NiJ9.fakeJobJwtPayload.fakeSignature0002",
		"CI_REGISTRY_PASSWORD":         "fake-registry-password-value-0003",
		"CI_DEPENDENCY_PROXY_PASSWORD": "fake-dependency-proxy-password-0004",
		// An id_tokens: entry the job declares, as the CI kit's template does.
		"CILOCK_ID_TOKEN": "eyJhbGciOiJSUzI1NiJ9.fakeIdTokenPayload.fakeSignature0005",
		// A planted, obviously fake key.
		"DEPLOY_PRIVATE_KEY": "FAKE-PRIVATE-KEY-FOR-TESTS-ONLY-0006",
	}

	var content strings.Builder
	// The command-run attestation's working directory, as the runner lays it out.
	content.WriteString(`"cwd": "/home/gitlab-runner/builds/` + identifiers["CI_RUNNER_SHORT_TOKEN"] + `/0/courts-demo/case-systems/filing-portal"` + "\n")
	for k, v := range identifiers {
		t.Setenv(k, v)
		content.WriteString(k + "-copy: " + v + "\n")
	}
	for k, v := range secrets {
		t.Setenv(k, v)
		content.WriteString(k + "-leaked: " + v + "\n")
	}

	want := make([]string, 0, len(secrets))
	for k := range secrets {
		want = append(want, "witness-env-value-"+strings.ReplaceAll(k, "_", "-"))
	}
	require.ElementsMatch(t, want, envValueRuleIDs(t, New(), content.String()),
		"every GitLab credential is a finding; no GitLab identifier is")
}
