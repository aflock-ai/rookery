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

// TestCIUserIdentitiesAreNotSecretsButCICredentialsAre: a clean GitLab
// pipeline started by a person failed `cilock run -a cred-leak
// --attestor-cred-leak-fail-on-detection` with exit 70 and three findings of
// witness-env-value-GITLAB-USER-LOGIN (attestation:environment, gitlab, gitlab).
// GITLAB_USER_LOGIN is on the default sensitive list (it stays masked in the
// environment attestation), so its value, the username of whoever started the
// pipeline, became a match rule, and the username is in the gitlab
// attestation and the git attestation by design.
//
// Every variable GitLab and GitHub set to name the person or account that
// started the job is pinned here with a realistic value, at least
// minValueMatchLength long, so a future glob cannot turn an identity into a
// leak either. The credentials of the same job must still be found.
func TestCIUserIdentitiesAreNotSecretsButCICredentialsAre(t *testing.T) {
	identities := map[string]string{
		"GITLAB_USER_LOGIN": "jordan.lee",
		"GITLAB_USER_NAME":  "Jordan Lee",
		"GITLAB_USER_EMAIL": "jordan.lee@courts-demo.example.invalid",
		"GITLAB_USER_ID":    "400000004",
		"CI_COMMIT_AUTHOR":  "Jordan Lee <jordan.lee@courts-demo.example.invalid>",
		// GitHub Actions' equivalents.
		"GITHUB_ACTOR":            "jordan-lee-gh",
		"GITHUB_ACTOR_ID":         "500000005",
		"GITHUB_TRIGGERING_ACTOR": "jordan-lee-gh",
		"GITHUB_REPOSITORY_OWNER": "courts-demo-org",
	}
	secrets := map[string]string{
		"CI_JOB_TOKEN":         "glcbt-64_fakeJobTokenValue000000000011",
		"CI_JOB_JWT":           "eyJhbGciOiJSUzI1NiJ9.fakeJobJwtPayload.fakeSignature0012",
		"CI_JOB_JWT_V2":        "eyJhbGciOiJSUzI1NiJ9.fakeJobJwtV2Payload.fakeSignature0013",
		"CI_REGISTRY_PASSWORD": "fake-registry-password-value-0014",
		// An id_tokens: entry the job declares, as the CI kit's template does.
		"CILOCK_ID_TOKEN":    "eyJhbGciOiJSUzI1NiJ9.fakeIdTokenPayload.fakeSignature0015",
		"DEPLOY_PRIVATE_KEY": "FAKE-PRIVATE-KEY-FOR-TESTS-ONLY-0016",
		"GITHUB_TOKEN":       "ghs_fakeGitHubInstallationToken0000017",
	}
	a := New()
	for k, v := range identities {
		if a.isValueMatchCandidate(k, v, a.getSensitiveEnvVarsList()) {
			t.Errorf("%s names who ran the job; it is not a credential", k)
		}
	}

	var content strings.Builder
	// Where the username sits in a real run: the environment attestation
	// (a masked key keeps its name, other identity keys keep their values),
	// the gitlab attestation and the git attestation.
	content.WriteString(`{"type":"https://aflock.ai/attestations/environment/v0.1","variables":{"GITLAB_USER_LOGIN":"****","GITLAB_USER_NAME":"Jordan Lee","GITLAB_USER_EMAIL":"jordan.lee@courts-demo.example.invalid","HOME":"/home/jordan.lee"}}` + "\n")
	content.WriteString(`{"type":"https://aflock.ai/attestations/gitlab/v0.1","userlogin":"jordan.lee","useremail":"jordan.lee@courts-demo.example.invalid","projecturl":"https://gitlab.courts-demo.example.invalid/jordan.lee/filing-portal"}` + "\n")
	content.WriteString(`{"type":"https://aflock.ai/attestations/git/v0.1","authorname":"Jordan Lee","authoremail":"jordan.lee@courts-demo.example.invalid","committername":"jordan.lee"}` + "\n")
	content.WriteString(`{"type":"https://aflock.ai/attestations/github/v0.1","actor":"jordan-lee-gh","owner":"courts-demo-org"}` + "\n")
	for k, v := range identities {
		t.Setenv(k, v)
	}
	for k, v := range secrets {
		t.Setenv(k, v)
		content.WriteString(k + "-leaked: " + v + "\n")
	}

	want := make([]string, 0, len(secrets))
	for k := range secrets {
		want = append(want, "witness-env-value-"+strings.ReplaceAll(k, "_", "-"))
	}
	require.ElementsMatch(t, want, envValueRuleIDs(t, a, content.String()),
		"every CI credential is a finding; the identity of whoever started the job is not")
}
