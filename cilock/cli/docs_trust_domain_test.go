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
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A documented `cilock run` that signs against the PUBLIC Sigstore Fulcio must
// leave the TestifySec Platform entirely. Naming a Fulcio does not do that: with
// the platform still on, `run` keeps the platform TSA and the platform
// Archivista upload (internal/options/run.go, ResolvePlatformDefaults), so the
// evidence would mix a public-Sigstore certificate with a platform timestamp.
// The command has to turn the platform off (`--offline` or `--platform-url ""`)
// and name its own `--timestamp-servers` (#12201, docs audit).
//
// Every fenced block in the docs is read, workflow YAML included, since a
// `run:` step holds the same command.

var docAnyFence = regexp.MustCompile("(?ms)^```[^\\n]*\\n(.*?)^```")

// docRunArgs returns the flags of each `cilock run` in a block: the words
// after `run` up to the `--` that starts the wrapped command.
func docRunArgs(block string) [][]string {
	joined := strings.ReplaceAll(block, "\\\n", " ")
	var out [][]string
	for _, line := range strings.Split(joined, "\n") {
		words := docShellWord.FindAllString(line, -1)
		for i := 0; i+1 < len(words); i++ {
			if words[i] != "cilock" || words[i+1] != "run" {
				continue
			}
			var args []string
			for _, w := range words[i+2:] {
				if w == "--" {
					break
				}
				args = append(args, w)
			}
			out = append(out, args)
		}
	}
	return out
}

// publicSigstoreRunProblem names what a run against the public Sigstore Fulcio
// is missing, or "" when it is self-contained or does not use that Fulcio.
func publicSigstoreRunProblem(args []string) string {
	public, offline, tsa := false, false, false
	for i, a := range args {
		next := ""
		if i+1 < len(args) {
			next = args[i+1]
		}
		switch {
		case a == "--signer-fulcio-url" && strings.Contains(next, "fulcio.sigstore.dev"),
			strings.HasPrefix(a, "--signer-fulcio-url=") && strings.Contains(a, "fulcio.sigstore.dev"):
			public = true
		case a == "--offline", a == "--offline=true":
			offline = true
		case a == "--platform-url" && (next == `""` || next == "''"),
			a == "--platform-url=", a == `--platform-url=""`, a == "--platform-url=''":
			offline = true
		case a == "--timestamp-servers", strings.HasPrefix(a, "--timestamp-servers="):
			tsa = true
		}
	}
	switch {
	case !public:
		return ""
	case !offline:
		return `it keeps the platform TSA and upload; add --platform-url "" (or --offline)`
	case !tsa:
		return "it has no timestamp authority; name the public Sigstore TSA with --timestamp-servers"
	}
	return ""
}

func TestDocsPublicSigstoreRunsLeaveThePlatform(t *testing.T) {
	// The docs tree only; not the cilock module this package sits in.
	root := filepath.FromSlash("../../site/docs")
	runs := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !(strings.HasSuffix(path, ".md") || strings.HasSuffix(path, ".mdx")) {
			return err
		}
		raw, err := os.ReadFile(path) //nolint:gosec // the test reads its own docs tree
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		for _, m := range docAnyFence.FindAllStringSubmatch(string(raw), -1) {
			for _, args := range docRunArgs(m[1]) {
				runs++
				if why := publicSigstoreRunProblem(args); why != "" {
					t.Errorf("%s: `cilock run %s` signs against public Sigstore, but %s", rel, strings.Join(args, " "), why)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Non-vacuous: the docs show many `cilock run` commands.
	if runs < 20 {
		t.Fatalf("only %d `cilock run` commands were found in the docs; the scan is broken", runs)
	}
}

func TestPublicSigstoreRunProblemNamesWhatIsMissing(t *testing.T) {
	for _, c := range []struct {
		args string
		want string
	}{
		{"--step build -a git", ""},
		{"--step build --signer-fulcio-url https://fulcio.example.com", ""},
		{"--step build --signer-fulcio-url https://fulcio.sigstore.dev", "--platform-url"},
		{"--step build --signer-fulcio-url=https://fulcio.sigstore.dev --timestamp-servers https://timestamp.sigstore.dev/api/v1/timestamp", "--platform-url"},
		{`--step build --platform-url "" --signer-fulcio-url https://fulcio.sigstore.dev`, "--timestamp-servers"},
		{`--step build --platform-url "" --signer-fulcio-url https://fulcio.sigstore.dev --timestamp-servers https://timestamp.sigstore.dev/api/v1/timestamp`, ""},
		{"--step build --offline --signer-fulcio-url https://fulcio.sigstore.dev --timestamp-servers=https://timestamp.sigstore.dev/api/v1/timestamp", ""},
	} {
		got := publicSigstoreRunProblem(docShellWord.FindAllString(c.args, -1))
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: got %q, want a problem naming %q", c.args, got, c.want)
		}
	}
}
