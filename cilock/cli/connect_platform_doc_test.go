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
	"math/big"
	"os"
	"os/exec"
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
//   - the PLATFORM check accepts an https:// origin and refuses an empty one,
//     which would otherwise make every `--platform-url "$PLATFORM"` run offline;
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
	var guard string
	for _, b := range connectPlatformBlocks(t) {
		if b.lang == "bash" && strings.Contains(b.body, "PLATFORM=") && strings.Contains(b.body, "case ") {
			guard = b.body
		}
	}
	if guard == "" {
		t.Fatal("the page no longer sets and checks PLATFORM before using it")
	}
	run := func(value string) string {
		body := strings.Replace(guard, "PLATFORM=https://platform.testifysec.com", "PLATFORM="+value, 1)
		if body == guard {
			t.Fatal("the PLATFORM block's assignment changed; update this test")
		}
		out, err := exec.Command("bash", "-c", body).CombinedOutput()
		if err != nil {
			t.Fatalf("the PLATFORM block failed to run: %v\n%s", err, out)
		}
		return string(out)
	}
	if out := run("https://platform.example.test"); !strings.Contains(out, "platform: https://platform.example.test") {
		t.Fatalf("an https origin was not accepted:\n%s", out)
	}
	for _, bad := range []string{`""`, "http://platform.example.test", "platform.example.test"} {
		if out := run(bad); !strings.Contains(out, "is not an https:// URL") {
			t.Fatalf("PLATFORM=%s was not refused:\n%s", bad, out)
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
