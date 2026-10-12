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
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/egressguard"
)

// "Your first attestation" is the page a new reader copies from, block by
// block, in one shell (#12072, docs audit F04 and F06). This test does the
// same: it builds cilock from this module, then runs every bash block of the
// walkthrough in order, in a fresh workspace with an empty HOME (no platform
// session), the way a reader's shell would: without `set -e` or pipefail. It
// then checks what each step was meant to leave behind, so a block that
// fails quietly (an empty key ID that still lets the next command run) is
// caught by its result, not by its exit code.
//
// PATH holds cilock and the page's stated prerequisites, and deliberately
// neither shasum nor sha256sum: a Linux box without one of them is where the
// old `shasum | awk || sha256sum` line produced an empty key ID.

const firstAttestationPage = "../../site/docs/getting-started/first-attestation.md"

var (
	docFence   = regexp.MustCompile("(?ms)^```(\\w*)([^\\n]*)\\n(.*?)^```")
	docSection = regexp.MustCompile(`(?m)^## (\d+)\. `)
	docKeyID   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// The page's prerequisites, and what its blocks call. shasum and sha256sum
// are not here on purpose.
var firstAttestationTools = []string{"bash", "go", "git", "openssl", "jq", "base64", "sed", "awk", "tr", "grep", "mkdir", "cat", "mv", "rm"}

type docBlock struct {
	lang, title, body string
	section           int
}

func firstAttestationBlocks(t *testing.T) []docBlock {
	t.Helper()
	b, err := os.ReadFile(firstAttestationPage)
	if err != nil {
		t.Fatalf("read the page: %v", err)
	}
	doc := string(b)
	fences := docFence.FindAllStringSubmatchIndex(doc, -1)
	out := make([]docBlock, 0, len(fences))
	for _, m := range fences {
		section := 0
		for _, s := range docSection.FindAllStringSubmatchIndex(doc[:m[0]], -1) {
			n := 0
			for _, c := range doc[s[2]:s[3]] {
				n = n*10 + int(c-'0')
			}
			section = n
		}
		title := ""
		if t := regexp.MustCompile(`title="([^"]+)"`).FindStringSubmatch(doc[m[4]:m[5]]); t != nil {
			title = t[1]
		}
		out = append(out, docBlock{lang: doc[m[2]:m[3]], title: title, body: doc[m[6]:m[7]], section: section})
	}
	return out
}

// toolPath links each tool into one directory, so the shell sees nothing else.
func toolPath(t *testing.T, cilock string) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range firstAttestationTools {
		p, err := exec.LookPath(name)
		if err != nil {
			t.Fatalf("%s is a prerequisite of the first-attestation page and is not installed here", name)
		}
		if err := os.Symlink(p, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(cilock, filepath.Join(dir, "cilock")); err != nil {
		t.Fatal(err)
	}
	return dir
}

func goEnv(t *testing.T, key string) string {
	t.Helper()
	out, err := exec.Command("go", "env", key).Output()
	if err != nil {
		t.Fatalf("go env %s: %v", key, err)
	}
	return strings.TrimSpace(string(out))
}

func TestFirstAttestationPageRunsAsWritten(t *testing.T) {
	blocks := firstAttestationBlocks(t)

	bin := filepath.Join(t.TempDir(), "cilock")
	build := exec.Command("go", "build", "-o", bin, "./cmd/cilock")
	build.Dir = ".."
	// Building the binary under test is toolchain setup, not the test: on a
	// cold module cache it fetches modules, from hosts a module proxy chooses
	// (redirects included). It alone runs outside the egress guard (#12445);
	// the walkthrough below does not.
	build.Env = egressguard.SetupEnv()
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build cilock: %v\n%s", err, out)
	}

	root := t.TempDir()
	home := filepath.Join(root, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	// The reader's own Go build cache stands in for the reader's: building
	// the sample from an empty cache is minutes of stdlib, not the tutorial.
	env := []string{
		"PATH=" + toolPath(t, bin), "HOME=" + home, "XDG_CONFIG_HOME=" + filepath.Join(home, ".config"),
		"GOCACHE=" + goEnv(t, "GOCACHE"), "GOMODCACHE=" + goEnv(t, "GOMODCACHE"), "GOPATH=" + goEnv(t, "GOPATH"),
		"GOTOOLCHAIN=local", "GOFLAGS=", "GOWORK=off", "LANG=C",
	}
	work := filepath.Join(root, "demo-cilock")
	run := func(body string) (string, int) {
		dir := root
		if _, err := os.Stat(work); err == nil {
			dir = work
		}
		cmd := exec.Command("bash", "-c", body)
		cmd.Dir, cmd.Env = dir, env
		out, err := cmd.CombinedOutput()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatalf("run block: %v", err)
		}
		return string(out), code
	}

	var verifyOut, typesOut, denialOut string
	var sampleTypes, sampleSuccess string
	denials, skipped := 0, 0
	for i, b := range blocks {
		switch {
		case b.title == "policy.json":
			if err := os.WriteFile(filepath.Join(work, "policy.json"), []byte(b.body), 0o600); err != nil {
				t.Fatal(err)
			}
			continue
		case b.lang == "" && strings.Contains(b.body, "bound to step"):
			sampleSuccess = b.body
			continue
		case b.lang != "bash":
			continue
		case strings.Contains(b.body, "--directory-path"):
			// A variant for builds that write a directory; this walkthrough's
			// build writes one file.
			skipped++
			continue
		}
		out, code := run(b.body)
		if b.section == 8 {
			denials++
			denialOut = out
			if code == 0 {
				t.Fatalf("block %d (the deliberate denial) passed verification:\n%s", i, out)
			}
			continue
		}
		if code != 0 {
			t.Fatalf("block %d (section %d) exited %d:\n%s\n--- output\n%s", i, b.section, code, b.body, out)
		}
		switch {
		case strings.Contains(b.body, "cilock verify"):
			verifyOut = out
		case strings.Contains(b.body, "map(.type)"):
			typesOut = out
			sampleTypes = b.body
		}
	}
	if skipped != 1 || denials != 1 {
		t.Fatalf("the walkthrough's shape changed: %d variant block(s) skipped (want 1), %d denial block(s) (want 1)", skipped, denials)
	}

	// Step 5 put a real key ID and the public key into the policy, and it is
	// the key ID cilock gives the key the build was signed with.
	policy, err := os.ReadFile(filepath.Join(work, "policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(policy), "{{") {
		t.Fatalf("policy.json still has a placeholder after step 5:\n%s", policy)
	}
	var p struct {
		Publickeys map[string]struct{ Keyid, Key string }
	}
	if err := json.Unmarshal(policy, &p); err != nil {
		t.Fatalf("policy.json does not parse after step 5: %v", err)
	}
	keyid, _ := run("cilock keyid show testpub.pem")
	keyid = strings.Fields(keyid + " ")[0]
	if len(p.Publickeys) != 1 || p.Publickeys[keyid].Keyid != keyid || !docKeyID.MatchString(keyid) || p.Publickeys[keyid].Key == "" {
		t.Fatalf("policy.json trusts %v; want exactly the key cilock names %q, with its key", p.Publickeys, keyid)
	}
	var envelope struct{ Signatures []struct{ Keyid string } }
	att, _ := os.ReadFile(filepath.Join(work, "build.attestation.json"))
	if err := json.Unmarshal(att, &envelope); err != nil || len(envelope.Signatures) == 0 || envelope.Signatures[0].Keyid != keyid {
		t.Fatalf("the build was not signed by the key the policy trusts (%v)", err)
	}

	// Step 7 verified, and printed what the page says it prints.
	const bound = `bound to step "build" subject "go-build/v0.1/binary:myapp"`
	if !regexp.MustCompile(`(?m)^verified: sha256:[0-9a-f]{64} ` + regexp.QuoteMeta(bound)).MatchString(verifyOut) {
		t.Fatalf("step 7 did not print the verified line:\n%s", verifyOut)
	}
	if !strings.Contains(sampleSuccess, "verified: sha256:") || !strings.Contains(sampleSuccess, bound) {
		t.Fatalf("the page's success sample does not show what verify prints; it shows:\n%s", sampleSuccess)
	}

	// Step 3's sample lists exactly the attestation types the run recorded.
	var got []string
	if err := json.Unmarshal([]byte(typesOut[strings.Index(typesOut, "["):]), &got); err != nil {
		t.Fatalf("read the recorded types: %v\n%s", err, typesOut)
	}
	var sample []string
	for _, line := range strings.Split(sampleTypes, "\n") {
		if m := regexp.MustCompile(`^#\s+"(https://[^"]+)"`).FindStringSubmatch(line); m != nil {
			sample = append(sample, m[1])
		}
	}
	if strings.Join(sample, " ") != strings.Join(got, " ") {
		t.Fatalf("the page's sample types are\n  %v\nbut the run recorded\n  %v", sample, got)
	}

	// The denial fails because the policy does not trust the signer, which is
	// the reason the page gives for it, not for an incidental setup error.
	if !strings.Contains(denialOut, "no valid signatures for the provided verifiers found for keyids") {
		t.Fatalf("the deliberate denial failed for another reason:\n%s", denialOut)
	}
}
