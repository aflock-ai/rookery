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

package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The per-CI keyless examples in the docs must give each CI the token its
// signing route needs (#12201). The routes are decided before the wrapped
// command runs, by internal/options/signing_route.go decideSigningRoute:
//
//   - GitLab: the job's own `id_tokens:` entry for audience "sigstore", or the
//     run is refused (signing_route.go:83-92; the audience is
//     attestation/cijobtoken/cijobtoken.go:59, FulcioAudience).
//   - Buildkite and CircleCI: the signer fetches the job token itself, but only
//     on the platform route (signing_route.go:93-94). An explicit token, a
//     local key or a disabled platform takes the run off that route first
//     (signing_route.go:69-74).
//   - Public Sigstore on a CI other than GitHub: with the platform off the
//     route is offline (signing_route.go:69-70) and only GitHub's Fulcio signer
//     fetches its own token (plugins/signers/fulcio/fulcio.go:282-296), so the
//     run must pass one, and Kubernetes passes its projected token by path.

var docYAMLFence = regexp.MustCompile("(?ms)^```(?:yaml|yml)[^\\n]*\\n(.*?)^```")

// docHeadingSection returns the text under the heading line that starts with
// heading, up to the next heading at the same or a higher level.
func docHeadingSection(raw, heading string) string {
	lines := strings.Split(raw, "\n")
	for i, line := range lines {
		if !strings.HasPrefix(line, heading) {
			continue
		}
		level := len(line) - len(strings.TrimLeft(line, "#"))
		var out []string
		inFence := false
		for _, next := range lines[i+1:] {
			if strings.HasPrefix(next, "```") {
				inFence = !inFence
			}
			// A `# comment` inside a code block is not a heading.
			if n := len(next) - len(strings.TrimLeft(next, "#")); !inFence && n > 0 && n <= level && strings.HasPrefix(next[n:], " ") {
				break
			}
			out = append(out, next)
		}
		return strings.Join(out, "\n")
	}
	return ""
}

func hasArg(args []string, flags ...string) bool {
	for _, a := range args {
		for _, f := range flags {
			if a == f || strings.HasPrefix(a, f+"=") {
				return true
			}
		}
	}
	return false
}

func platformDisabled(args []string) bool {
	for i, a := range args {
		if a == "--offline" || a == "--platform-url=" || a == `--platform-url=""` {
			return true
		}
		if a == "--platform-url" && i+1 < len(args) && (args[i+1] == `""` || args[i+1] == "''") {
			return true
		}
	}
	return false
}

// gitlabTokenProblem: a GitLab job that runs `cilock run` on the platform route
// must declare an ID token for audience sigstore.
func gitlabTokenProblem(yaml string) string {
	for _, args := range docRunArgs(yaml) {
		if platformDisabled(args) || hasArg(args, "-k", "--signer-file-key-path", "--signer-fulcio-token", "--signer-fulcio-token-path") {
			continue
		}
		if !strings.Contains(yaml, "id_tokens:") || !regexp.MustCompile(`(?m)^\s*aud:\s*["']?sigstore["']?\s*$`).MatchString(yaml) {
			return "the job runs `cilock run` keyless but declares no id_tokens entry with aud: sigstore, so CI/lock refuses it before the build"
		}
	}
	return ""
}

// signerFetchProblem: a Buildkite or CircleCI platform run must leave the
// token to the signer.
func signerFetchProblem(args []string) string {
	switch {
	case platformDisabled(args):
		return "the platform is turned off, so the signer does not fetch the job token"
	case hasArg(args, "-k", "--signer-file-key-path"):
		return "a local key takes the run off the keyless route"
	case hasArg(args, "--signer-fulcio-token", "--signer-fulcio-token-path", "--signer-fulcio-token-env"):
		return "an explicit token replaces the job token the signer fetches"
	}
	return ""
}

// publicSigstoreTokenProblem: off the platform and off GitHub, the run passes
// its token itself.
func publicSigstoreTokenProblem(args []string) string {
	if !hasArg(args, "--signer-fulcio-url") {
		return ""
	}
	if !hasArg(args, "--signer-fulcio-token", "--signer-fulcio-token-path", "--signer-fulcio-token-env") {
		return "no token is passed, and only GitHub's Fulcio signer fetches one itself"
	}
	return ""
}

func readDoc(t *testing.T, rel string) string {
	t.Helper()
	// The docs tree only; not the cilock module this package sits in.
	root := filepath.FromSlash("../../site/docs")
	raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))) //nolint:gosec // the test reads its own docs tree
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func shellRuns(section string) [][]string {
	fences := docShellFence.FindAllStringSubmatch(section, -1)
	out := make([][]string, 0, len(fences))
	for _, m := range fences {
		out = append(out, docRunArgs(m[1])...)
	}
	return out
}

func TestDocsPerCIExamplesUseTheTokenTheirCINeeds(t *testing.T) {
	signer := readDoc(t, "guides/choose-a-signer.md")
	levels := readDoc(t, "guides/reach-a-supported-level.md")

	perCI := docHeadingSection(signer, "### Keyless signing per CI platform")
	platformCI := docHeadingSection(levels, "## GitLab.com, Buildkite, CircleCI and Kubernetes")
	if alt := strings.Index(platformCI, "### Alternative: public Sigstore"); alt >= 0 {
		platformCI = platformCI[:alt]
	}
	publicCI := docHeadingSection(levels, "### Alternative: public Sigstore")
	for name, section := range map[string]string{"choose-a-signer per-CI": perCI, "supported-level platform CI": platformCI, "supported-level public Sigstore": publicCI} {
		if section == "" {
			t.Fatalf("%s section not found; the headings this test reads have moved", name)
		}
	}

	gitlab := 0
	for _, m := range docYAMLFence.FindAllStringSubmatch(perCI, -1) {
		if len(docRunArgs(m[1])) == 0 {
			continue
		}
		gitlab++
		if why := gitlabTokenProblem(m[1]); why != "" {
			t.Errorf("choose-a-signer GitLab example: %s", why)
		}
	}
	if gitlab == 0 {
		t.Error("choose-a-signer has no GitLab `cilock run` example to check")
	}

	fetch := 0
	for _, m := range docShellFence.FindAllStringSubmatch(perCI, -1) {
		if !strings.Contains(m[1], "Buildkite") && !strings.Contains(m[1], "CircleCI") {
			continue
		}
		for _, args := range docRunArgs(m[1]) {
			fetch++
			if why := signerFetchProblem(args); why != "" {
				t.Errorf("choose-a-signer Buildkite/CircleCI example: %s", why)
			}
		}
	}
	for _, args := range shellRuns(platformCI) {
		fetch++
		if why := signerFetchProblem(args); why != "" {
			t.Errorf("supported-level GitLab.com/Buildkite/CircleCI platform run: %s", why)
		}
	}
	if fetch < 2 {
		t.Errorf("found %d Buildkite/CircleCI platform runs, want both pages' examples", fetch)
	}

	public := 0
	for _, args := range shellRuns(publicCI) {
		public++
		if why := publicSigstoreTokenProblem(args); why != "" {
			t.Errorf("supported-level public Sigstore run: %s", why)
		}
	}
	if public == 0 {
		t.Error("the supported-level public Sigstore alternative has no `cilock run` to check")
	}
	if !strings.Contains(publicCI, "--signer-fulcio-token-path") {
		t.Error("the supported-level public Sigstore alternative no longer says how Kubernetes passes its projected token (--signer-fulcio-token-path)")
	}
}

// Each rule goes red on a deliberately broken copy of the example it guards.
func TestPerCITokenRulesCatchABrokenExample(t *testing.T) {
	gitlabOK := "build:\n  id_tokens:\n    SIGSTORE_ID_TOKEN:\n      aud: sigstore\n  script:\n    - cilock run --step build -- make build\n"
	if why := gitlabTokenProblem(gitlabOK); why != "" {
		t.Fatalf("a correct GitLab job is flagged: %s", why)
	}
	for name, broken := range map[string]string{
		"no id_tokens":   "build:\n  script:\n    - cilock run --step build -- make build\n",
		"wrong audience": strings.Replace(gitlabOK, "aud: sigstore", "aud: https://platform.testifysec.com/archivista", 1),
	} {
		if gitlabTokenProblem(broken) == "" {
			t.Errorf("GitLab rule misses %s", name)
		}
	}

	if why := signerFetchProblem(docShellWord.FindAllString("--step build", -1)); why != "" {
		t.Fatalf("a correct Buildkite run is flagged: %s", why)
	}
	for _, broken := range []string{
		`--step build --signer-fulcio-token "$BUILDKITE_TOKEN"`,
		`--step build --platform-url ""`,
		"--step build --offline",
		"--step build -k build.key",
	} {
		if signerFetchProblem(docShellWord.FindAllString(broken, -1)) == "" {
			t.Errorf("Buildkite/CircleCI rule misses %q", broken)
		}
	}

	publicOK := `--step build --platform-url "" --signer-fulcio-url https://fulcio.sigstore.dev --signer-fulcio-token-path /var/run/sigstore/token --timestamp-servers https://timestamp.sigstore.dev/api/v1/timestamp`
	if why := publicSigstoreTokenProblem(docShellWord.FindAllString(publicOK, -1)); why != "" {
		t.Fatalf("a correct Kubernetes public Sigstore run is flagged: %s", why)
	}
	broken := strings.Replace(publicOK, " --signer-fulcio-token-path /var/run/sigstore/token", "", 1)
	if publicSigstoreTokenProblem(docShellWord.FindAllString(broken, -1)) == "" {
		t.Error("public Sigstore rule misses a run with no token")
	}

	if docHeadingSection("## A\nx\n### B\ny\n## C\nz", "## A") != "x\n### B\ny" {
		t.Error("docHeadingSection does not stop at the next heading of the same level")
	}
	if docHeadingSection("### A\n```bash\n# Buildkite\ncilock run\n```\n## C", "### A") != "```bash\n# Buildkite\ncilock run\n```" {
		t.Error("docHeadingSection stops at a `#` comment inside a code block")
	}
}
