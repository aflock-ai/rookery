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

package options

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	platformconfig "github.com/aflock-ai/rookery/cilock/internal/config"

	_ "github.com/aflock-ai/rookery/plugins/signers/file"
	_ "github.com/aflock-ai/rookery/plugins/signers/fulcio"
)

// The four pages that lead with TestifySec Platform signing (#12201, docs
// audit) make claims about what a documented `cilock run` does under each CI
// identity: which CA and TSA it signs and timestamps with, whether it uploads,
// and how it fails with no identity. These fixtures run the DOCUMENTED command,
// lifted from the page, through the real flag set and resolver under each
// claimed identity, and hold every claim to what the resolver does. The
// identities are simulated in-process: a GitHub Actions OIDC endpoint served by
// httptest, the GitLab job's declared ID token, and the Buildkite and CircleCI
// markers whose tokens the signer fetches at signing time. Nothing signs or
// uploads, and nothing reaches a network.

// docsRoot is the cilock documentation tree, relative to this package.
var docsRoot = filepath.FromSlash("../../../site/docs")

func readDoc(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(docsRoot, filepath.FromSlash(rel))) //nolint:gosec // the test reads its own docs tree
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var docFence = regexp.MustCompile("(?ms)^\\s*```[^\\n]*\\n(.*?)^\\s*```")

// documentedRunFlags returns the flags of the first `cilock run` in the page
// whose full command contains every marker. It fails the test when the page
// no longer documents such a command, because a fixture with no command
// behind it would pass vacuously.
func documentedRunFlags(t *testing.T, page, doc string, markers ...string) []string {
	t.Helper()
	for _, m := range docFence.FindAllStringSubmatch(doc, -1) {
		block := strings.ReplaceAll(m[1], "\\\n", " ")
		for _, line := range strings.Split(block, "\n") {
			i := strings.Index(line, "cilock run")
			if i < 0 {
				continue
			}
			cmdline := line[i:]
			ok := true
			for _, mk := range markers {
				if !strings.Contains(cmdline, mk) {
					ok = false
				}
			}
			if !ok {
				continue
			}
			var flags []string
			for _, w := range strings.Fields(cmdline)[2:] {
				if w == "--" {
					return flags
				}
				flags = append(flags, w)
			}
			t.Fatalf("%s: `%s` has no `--` before the wrapped command", page, cmdline)
		}
	}
	t.Fatalf("%s no longer documents a `cilock run` containing %q; update the fixture with the page", page, markers)
	return nil
}

// ciIdentity configures this process as one CI job. Every other provider's
// markers are cleared first, since GitHub's own runners set GITHUB_ACTIONS and
// it outranks Buildkite and CircleCI in detection.
type ciIdentity struct {
	name  string
	setup func(t *testing.T)
}

func clearCIIdentities(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"CI", "GITHUB_ACTIONS", "GITHUB_REPOSITORY", "ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
		"GITLAB_CI", "CI_SERVER_URL", "CI_JOB_ID", "CI_PROJECT_PATH", "CI_JOB_JWT",
		"SIGSTORE_ID_TOKEN", "CILOCK_LOGIN_ID_TOKEN", "CILOCK_ARCHIVISTA_ID_TOKEN",
		"BUILDKITE", "CIRCLECI", platformconfig.PlatformURLEnv,
	} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
	platformconfig.MarkTrustedPlatformBinding("")
	t.Cleanup(func() { platformconfig.MarkTrustedPlatformBinding(""); _ = os.Unsetenv(platformconfig.PlatformURLEnv) })
}

// githubActionsJob stands in for a job with `permissions: { id-token: write }`:
// the runner's OIDC endpoint answers with a compact JWT for any audience.
var githubActionsJob = ciIdentity{"GitHub Actions", func(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "bearer runner-request-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"value": "eyJhbGciOiJSUzI1NiJ9.eyJhdWQiOiJzaWdzdG9yZSJ9.c2ln"})
	}))
	t.Cleanup(srv.Close)
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("GITHUB_REPOSITORY", "acme/app")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", srv.URL)
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "runner-request-token")
}}

// gitLabJob declares the documented `id_tokens: SIGSTORE_ID_TOKEN: aud: sigstore`.
var gitLabJob = ciIdentity{"GitLab.com", func(t *testing.T) {
	t.Setenv("GITLAB_CI", "true")
	t.Setenv("CI_SERVER_URL", "https://gitlab.example")
	t.Setenv("CI_JOB_ID", "10")
	t.Setenv("SIGSTORE_ID_TOKEN", testGitLabJWT("sigstore", "10"))
}}

var buildkiteJob = ciIdentity{"Buildkite", func(t *testing.T) { t.Setenv("BUILDKITE", "true") }}

var circleCIJob = ciIdentity{"CircleCI", func(t *testing.T) { t.Setenv("CIRCLECI", "true") }}

// resolveDocumented resolves a documented command under one identity, the way
// `cilock run` does before it starts the wrapped command.
func resolveDocumented(t *testing.T, id *ciIdentity, flags []string) (*resolvedRun, error) {
	t.Helper()
	isolateCredentialStore(t)
	clearCIIdentities(t)
	if id != nil {
		id.setup(t)
	}
	// AddFlags reads ACTIONS_ID_TOKEN_REQUEST_URL for the --archivista-oidc
	// default, so the identity is in place before the flag set is built.
	cmd, ro := newRunCmd(t)
	if err := cmd.ParseFlags(flags); err != nil {
		t.Fatalf("documented flags %q do not parse: %v", flags, err)
	}
	ro.ResolvePlatformDefaults(cmd)
	if err := ro.AgentIdentityError(); err != nil {
		t.Fatalf("unexpected agent identity error: %v", err)
	}
	return &resolvedRun{ro, fulcioURL(t, cmd)}, ro.PreflightIdentity(cmd)
}

// resolvedRun is a resolved documented command: its options and the Fulcio the
// signer was given.
type resolvedRun struct {
	*RunOptions
	fulcio string
}

// documentedEndpoints are the CA, TSA and evidence store the pages name for the
// hosted platform. They must be what the compiled default derives.
func documentedEndpoints(t *testing.T) platformconfig.PlatformConfig {
	t.Helper()
	pc := platformconfig.Derive(platformconfig.DefaultPlatformURL)
	signer := readDoc(t, "guides/choose-a-signer.md")
	store := readDoc(t, "guides/store-attestations-in-archivista.md")
	for _, c := range []struct{ page, doc, url string }{
		{"choose-a-signer", signer, pc.Fulcio},
		{"choose-a-signer", signer, pc.TSA},
		{"store-attestations-in-archivista", store, pc.Archivista},
	} {
		if !strings.Contains(c.doc, "`"+c.url+"`") {
			t.Errorf("%s does not name %s, the endpoint the default platform derives", c.page, c.url)
		}
	}
	return pc
}

func signsWithPlatform(t *testing.T, who string, ro *resolvedRun, pc platformconfig.PlatformConfig) {
	t.Helper()
	if got := ro.fulcio; got != pc.Fulcio {
		t.Errorf("%s: signs with Fulcio %q, the docs say %q", who, got, pc.Fulcio)
	}
	if len(ro.TimestampServers) != 1 || ro.TimestampServers[0] != pc.TSA {
		t.Errorf("%s: timestamps with %v, the docs say %q", who, ro.TimestampServers, pc.TSA)
	}
}

func TestDocumentedPlatformSigningMatchesTheResolver(t *testing.T) {
	pc := documentedEndpoints(t)

	signer := readDoc(t, "guides/choose-a-signer.md")
	bare := documentedRunFlags(t, "choose-a-signer", signer, "cilock run --step build -- go build -o myapp ./")

	t.Run("choose-a-signer: GitHub Actions job signs keyless with the platform", func(t *testing.T) {
		ro, err := resolveDocumented(t, &githubActionsJob, bare)
		if err != nil {
			t.Fatalf("the documented command is refused in a GitHub job with id-token: write: %v", err)
		}
		signsWithPlatform(t, "GitHub Actions", ro, pc)
		if !ro.SignerIsWorkflowIdentity() {
			t.Error("the docs say a CI job signs as the CI workload; the resolver chose another identity")
		}
	})

	t.Run("choose-a-signer: no identity stops with the documented message", func(t *testing.T) {
		quoted := regexp.MustCompile("the run stops before the wrapped command starts: `([^`]+)`").FindStringSubmatch(signer)
		if quoted == nil {
			t.Fatal("choose-a-signer no longer quotes the no-identity error")
		}
		_, err := resolveDocumented(t, nil, bare)
		if err == nil {
			t.Fatal("a bare run with no identity must stop before the wrapped command, as the docs say")
		}
		if err.Error() != quoted[1] {
			t.Errorf("no-identity error\n got: %s\ndocs: %s", err.Error(), quoted[1])
		}
	})

	perCI := documentedRunFlags(t, "choose-a-signer", signer, "cilock run --step build -- make build")
	for _, id := range []ciIdentity{gitLabJob, buildkiteJob, circleCIJob} {
		t.Run("choose-a-signer: "+id.name+" signs with the platform", func(t *testing.T) {
			ro, err := resolveDocumented(t, &id, perCI)
			if err != nil {
				t.Fatalf("the documented per-CI command is refused on %s: %v", id.name, err)
			}
			signsWithPlatform(t, id.name, ro, pc)
		})
	}

	level := readDoc(t, "guides/reach-a-supported-level.md")
	levelFlags := documentedRunFlags(t, "reach-a-supported-level", level, "-a environment,git,slsa", "-o build.bundle.json")
	if strings.Contains(strings.Join(levelFlags, " "), "platform-url") || strings.Contains(strings.Join(levelFlags, " "), "signer-") {
		t.Fatalf("reach-a-supported-level's first keyless command is not the platform one: %q", levelFlags)
	}
	if !strings.Contains(level, "It does not upload the evidence") {
		t.Fatal("reach-a-supported-level no longer says the GitLab/Buildkite/CircleCI command does not upload; re-check the claim below")
	}
	for _, id := range []ciIdentity{gitLabJob, buildkiteJob, circleCIJob} {
		t.Run("reach-a-supported-level: "+id.name+" signs with the platform and does not upload", func(t *testing.T) {
			ro, err := resolveDocumented(t, &id, levelFlags)
			if err != nil {
				t.Fatalf("refused on %s: %v", id.name, err)
			}
			signsWithPlatform(t, id.name, ro, pc)
			if ro.ArchivistaOptions.Enable {
				t.Errorf("%s: the docs say this command does not upload, but the resolver enabled the upload", id.name)
			}
		})
	}

	for _, c := range []struct{ page, rel string }{
		{"store-attestations-in-archivista", "guides/store-attestations-in-archivista.md"},
		{"defending-against-supply-chain-attacks", "tutorials/defending-against-supply-chain-attacks.md"},
	} {
		doc := readDoc(t, c.rel)
		var flags []string
		if c.page == "store-attestations-in-archivista" {
			flags = documentedRunFlags(t, c.page, doc, "cilock run --step build -- go build ./cmd/myapp")
		} else {
			flags = documentedRunFlags(t, c.page, doc, "--step trivy-scan")
		}
		if !strings.Contains(doc, "--enable-archivista=false") {
			t.Fatalf("%s no longer documents --enable-archivista=false as the file-only opt-out", c.page)
		}
		t.Run(c.page+": GitHub Actions job signs, timestamps and uploads to the platform", func(t *testing.T) {
			ro, err := resolveDocumented(t, &githubActionsJob, flags)
			if err != nil {
				t.Fatalf("refused in a GitHub job: %v", err)
			}
			signsWithPlatform(t, "GitHub Actions", ro, pc)
			if !ro.ArchivistaOptions.Enable || ro.ArchivistaOptions.Url != pc.Archivista {
				t.Errorf("the docs say the job uploads to %s; resolver: enable=%v url=%q", pc.Archivista, ro.ArchivistaOptions.Enable, ro.ArchivistaOptions.Url)
			}
			if ro.ArchivistaOptions.Audience != pc.OIDCAudience {
				t.Errorf("upload audience %q, the docs say the job token is minted for %q", ro.ArchivistaOptions.Audience, pc.OIDCAudience)
			}
		})
		t.Run(c.page+": --enable-archivista=false keeps the evidence as a file", func(t *testing.T) {
			ro, err := resolveDocumented(t, &githubActionsJob, append(append([]string{}, flags...), "--enable-archivista=false"))
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			if ro.ArchivistaOptions.Enable {
				t.Error("the docs say an explicit --enable-archivista=false always wins; the resolver still uploads")
			}
			signsWithPlatform(t, "GitHub Actions (file only)", ro, pc)
		})
	}
}
