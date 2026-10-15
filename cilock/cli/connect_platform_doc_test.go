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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/policy"
)

// "Connect to the platform" continues "Your first attestation" (#12072, docs
// audit F04). Its keyless run, upload, hydration, human signature and stored
// verification need a signed-in platform session, so they are not run here.
// What can be checked offline is:
//
//   - the PLATFORM check accepts an https:// origin, and on anything else exits
//     nonzero before the page's next command runs: an empty value would turn
//     `run`/`sign`/`verify` offline and send `login`/`use`/`doctor` to the
//     hosted default;
//   - every cilock command names `--platform-url "$PLATFORM"`, so a
//     self-hosted reader never mixes their platform with the hosted default;
//   - policy-platform.json, with an email and a platform filled in as the page
//     fills them, trusts exactly that person under the platform's Fulcio
//     issuer, is a policy `cilock policy draft` hydrates (both sentinels empty
//     and named), and validates once hydration has filled them.

const connectPlatformPage = "../../site/docs/getting-started/connect-to-the-platform.md"

type connectBlock struct{ lang, title, body string }

func connectPlatformBlocks(t *testing.T) []connectBlock {
	t.Helper()
	b, err := os.ReadFile(connectPlatformPage)
	if err != nil {
		t.Fatalf("read the page: %v", err)
	}
	doc := string(b)
	fences := docFence.FindAllStringSubmatch(doc, -1)
	out := make([]connectBlock, 0, len(fences))
	for _, m := range fences {
		title := ""
		if i := strings.Index(m[2], `title="`); i >= 0 {
			title = strings.SplitN(m[2][i+len(`title="`):], `"`, 2)[0]
		}
		out = append(out, connectBlock{lang: m[1], title: title, body: m[3]})
	}
	return out
}

func TestConnectPlatformPageChecksPLATFORM(t *testing.T) {
	blocks := connectPlatformBlocks(t)
	guardAt := -1
	for i, b := range blocks {
		if b.lang == "bash" && strings.Contains(b.body, "PLATFORM=") && strings.Contains(b.body, "case ") {
			guardAt = i
			break
		}
	}
	if guardAt < 0 || guardAt+1 >= len(blocks) {
		t.Fatal("the page no longer sets and checks PLATFORM before a command that uses it")
	}
	guard, next := blocks[guardAt].body, blocks[guardAt+1].body
	if !strings.Contains(next, "cilock ") {
		t.Fatalf("the block after the PLATFORM check runs no cilock command; update this test:\n%s", next)
	}

	// A stub cilock records every call, so the test sees whether the page's
	// next command ran and which platform it was given.
	bin := t.TempDir()
	calls := filepath.Join(bin, "calls")
	stub := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '" + calls + "'\n"
	if err := os.WriteFile(filepath.Join(bin, "cilock"), []byte(stub), 0o755); err != nil { //nolint:gosec // the stub must be executable
		t.Fatal(err)
	}
	run := func(value string) (out, reached string, err error) {
		body := strings.Replace(guard, "PLATFORM=https://platform.testifysec.com", "PLATFORM="+value, 1)
		if body == guard {
			t.Fatal("the PLATFORM block's assignment changed; update this test")
		}
		_ = os.Remove(calls)
		cmd := exec.Command("bash", "-c", body+"\n"+next)
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		b, err := cmd.CombinedOutput()
		r, _ := os.ReadFile(calls)
		return string(b), string(r), err
	}

	out, reached, err := run("https://platform.example.test")
	if err != nil || !strings.Contains(out, "platform: https://platform.example.test") {
		t.Fatalf("an https origin was not accepted (err=%v):\n%s", err, out)
	}
	if !strings.Contains(reached, "--platform-url https://platform.example.test") {
		t.Fatalf("with a valid PLATFORM the next command did not run against it; cilock saw:\n%s", reached)
	}
	for _, bad := range []string{`""`, "http://platform.example.test", "platform.example.test", "https://"} {
		out, reached, err := run(bad)
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() == 0 {
			t.Errorf("PLATFORM=%s: the check did not exit nonzero (err=%v):\n%s", bad, err, out)
		}
		if reached != "" {
			t.Errorf("PLATFORM=%s: the check failed but the next command still ran: cilock %s", bad, reached)
		}
		if !strings.Contains(out, "is not an https:// URL") {
			t.Errorf("PLATFORM=%s: the check did not say why:\n%s", bad, out)
		}
	}
}

// Every cilock command on the page names the platform it targets. login,
// whoami, use, doctor and trust fall back to the compiled-in hosted default
// when --platform-url is omitted, so a bare `cilock use` after a self-hosted
// login inspects or changes a different session from the one just created.
func TestConnectPlatformPageNamesThePlatformOnEveryCommand(t *testing.T) {
	cilockCmd := regexp.MustCompile(`(?:^|[\s$(])cilock\s+([a-z][a-z-]*)`)
	seen := map[string]bool{}
	for _, b := range connectPlatformBlocks(t) {
		if b.lang != "bash" {
			continue
		}
		for _, line := range strings.Split(strings.ReplaceAll(b.body, "\\\n", " "), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			for _, m := range cilockCmd.FindAllStringSubmatch(line, -1) {
				seen[m[1]] = true
				if !strings.Contains(line, `--platform-url "$PLATFORM"`) {
					t.Errorf("`cilock %s` does not pass --platform-url \"$PLATFORM\": %s", m[1], strings.TrimSpace(line))
				}
			}
		}
	}
	for _, sub := range []string{"login", "whoami", "use", "doctor", "run", "sign", "verify", "trust"} {
		if !seen[sub] {
			t.Errorf("the page no longer runs `cilock %s`; update this test", sub)
		}
	}
}

func testCertPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test platform fulcio"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestConnectPlatformPagePolicyTrustsThePersonAndHydrates(t *testing.T) {
	var source string
	for _, b := range connectPlatformBlocks(t) {
		if b.title == "policy-platform.json" {
			source = b.body
		}
	}
	if source == "" {
		t.Fatal("the page has no policy-platform.json block")
	}
	const email, platform = "ada@example.test", "https://platform.example.test"
	filled := strings.NewReplacer("__YOUR_EMAIL__", email, "__PLATFORM__", platform).Replace(source)
	// Placeholders are __NAME__, never {{NAME}}: braces are glob alternation
	// in a cert constraint, so an unfilled {{...}} would be matched as a glob.
	if regexp.MustCompile(`__[A-Z_]+__|\{\{`).MatchString(filled) {
		t.Fatalf("a placeholder the page does not fill is left:\n%s", filled)
	}
	var p policy.Policy
	if err := json.Unmarshal([]byte(filled), &p); err != nil {
		t.Fatalf("policy-platform.json does not parse as a policy: %v", err)
	}

	// The functionary is this person, certified by the platform's Fulcio, and
	// nobody else: no wildcard email and no wildcard root.
	step, ok := p.Steps["build"]
	if !ok || len(step.Functionaries) != 1 {
		t.Fatalf("want one functionary on step build, got %+v", p.Steps)
	}
	c := step.Functionaries[0].CertConstraint
	if strings.Join(c.Emails, ",") != email || strings.Join(c.Roots, ",") != "fulcio-root" || c.Extensions.Issuer != platform+"/fulcio/oidc" {
		t.Fatalf("the functionary trusts emails=%v roots=%v issuer=%q; want exactly %s under %s/fulcio/oidc via fulcio-root",
			c.Emails, c.Roots, c.Extensions.Issuer, email, platform)
	}

	// `cilock policy draft` would fill both trust slots, and refuses nothing.
	plan, err := planLocalHydration(&p)
	if err != nil {
		t.Fatalf("policy draft would refuse this policy: %v", err)
	}
	if !plan.fillRoot || !plan.fillTSA {
		t.Fatalf("policy draft would not fill both trust slots (root=%v tsa=%v)", plan.fillRoot, plan.fillTSA)
	}
	// Once hydration has placed the certificates, the policy validates.
	cert := testCertPEM(t)
	p.Roots["fulcio-root"] = policy.Root{Certificate: cert}
	p.TimestampAuthorities["platform-tsa"] = policy.Root{Certificate: cert}
	if err := p.Validate(); err != nil {
		t.Fatalf("the hydrated policy does not validate: %v", err)
	}
}
