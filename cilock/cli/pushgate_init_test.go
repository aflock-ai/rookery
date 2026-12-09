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

package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The scenarios below replay the theorems in
// formal/pushgate-policy-ceremony/PolicyCeremony/Bundle.lean against the
// planner `cilock pushgate init` uses (judge #25285).

func testInitSetup() initSetup {
	return initSetup{
		Repo:            "github.com/acme/widget",
		TTL:             8 * time.Hour,
		PolicySHA256:    strings.Repeat("a", 64),
		Definition:      "widget",
		Tag:             "v1",
		Mode:            "warn",
		CI:              "github",
		AdmissionSHA256: strings.Repeat("b", 64),
	}
}

// setup_one_passkey: on a fresh tenant init asks for the whole setup bundle,
// all six grants, in one approval.
func TestPushgateInitFreshTenantAsksOneBundleOfSix(t *testing.T) {
	s := testInitSetup()
	desired := setupBundle(s)
	got := pendingGrants(desired, nil)
	if !reflect.DeepEqual(got, desired) {
		t.Fatalf("fresh tenant pending = %v, want the whole bundle %v", got, desired)
	}
	kinds := make([]string, 0, len(got))
	for _, g := range got {
		kinds = append(kinds, g.Kind)
	}
	want := []string{initGrantConnect, initGrantAgent, initGrantPublish, initGrantAssign, initGrantCITrust, initGrantAdmission}
	if !reflect.DeepEqual(kinds, want) {
		t.Fatalf("bundle kinds = %v, want %v (Bundle.lean setupBundle order)", kinds, want)
	}
	if n := approvalPages(got); n != 1 {
		t.Fatalf("approval pages = %d, want 1", n)
	}
}

// init_idempotent: from ANY ledger, approving what init asked for leaves
// nothing pending, so a second run opens no browser.
func TestPushgateInitSecondRunAsksNothing(t *testing.T) {
	desired := setupBundle(testInitSetup())
	for mask := 0; mask < 1<<len(desired); mask++ {
		var ledger []initGrant
		for i, g := range desired {
			if mask&(1<<i) != 0 {
				ledger = append(ledger, g)
			}
		}
		first := pendingGrants(desired, ledger)
		if len(first) != len(desired)-len(ledger) {
			t.Fatalf("mask %b: asked for %d grants with %d of %d granted", mask, len(first), len(ledger), len(desired))
		}
		for _, g := range first {
			for _, have := range ledger {
				if g == have {
					t.Fatalf("mask %b: asked again for granted %v", mask, g)
				}
			}
		}
		ledger = append(ledger, first...) // the human approves the bundle
		if again := pendingGrants(desired, ledger); len(again) != 0 {
			t.Fatalf("mask %b: second run asks for %v", mask, again)
		}
		if n := approvalPages(pendingGrants(desired, ledger)); n != 0 {
			t.Fatalf("mask %b: second run opens %d approval pages", mask, n)
		}
	}
}

// A grant counts as done only for its exact contents. Changing any field the
// page shows (bytes, name, tag, mode, lifetime, repository) asks again.
func TestPushgateInitChangedGrantIsAskedAgain(t *testing.T) {
	base := testInitSetup()
	granted := setupBundle(base)
	mutations := map[string]func(*initSetup){
		"policy bytes":    func(s *initSetup) { s.PolicySHA256 = strings.Repeat("c", 64) },
		"release name":    func(s *initSetup) { s.Definition = "other" },
		"tag":             func(s *initSetup) { s.Tag = "v2" },
		"mode":            func(s *initSetup) { s.Mode = "block" },
		"agent lifetime":  func(s *initSetup) { s.TTL = 2 * time.Hour },
		"repository":      func(s *initSetup) { s.Repo = "github.com/acme/other" },
		"admission bytes": func(s *initSetup) { s.AdmissionSHA256 = strings.Repeat("d", 64) },
	}
	for name, mutate := range mutations {
		s := base
		mutate(&s)
		if got := pendingGrants(setupBundle(s), granted); len(got) == 0 {
			t.Errorf("%s changed, but init asks for nothing", name)
		}
	}
}

// setup_ci_read_only and setup_assigns_published.
func TestPushgateInitBundleShape(t *testing.T) {
	var publish, assign *initGrant
	for _, g := range setupBundle(testInitSetup()) {
		switch g.Kind {
		case initGrantCITrust:
			if g.Scope != "read" {
				t.Errorf("ci trust scope = %q, want read", g.Scope)
			}
		case initGrantPublish:
			publish = &g
		case initGrantAssign:
			assign = &g
		}
	}
	if publish == nil || assign == nil {
		t.Fatal("bundle lacks publish or assign")
	}
	if assign.PolicySHA256 != publish.PolicySHA256 || assign.Definition != publish.Definition || assign.Tag != publish.Tag {
		t.Errorf("assigned %v is not the published %v", assign, publish)
	}
}

// Without --ci there is no CI trust and no admission policy to sign.
func TestPushgateInitWithoutCI(t *testing.T) {
	s := testInitSetup()
	s.CI, s.AdmissionSHA256 = "", ""
	for _, g := range setupBundle(s) {
		if g.Kind == initGrantCITrust || g.Kind == initGrantAdmission {
			t.Fatalf("no --ci, but the bundle carries %v", g)
		}
	}
}

func writeInitFixture(t *testing.T) (policy, admission string) {
	t.Helper()
	dir := t.TempDir()
	policy = filepath.Join(dir, "policy.json")
	admission = filepath.Join(dir, "admission.json")
	if err := os.WriteFile(policy, []byte(`{"steps":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(admission, []byte(`{"steps":{"ci":{}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return policy, admission
}

func TestPushgateInitPlanPrintsOnePage(t *testing.T) {
	policy, admission := writeInitFixture(t)
	out, err := runCmd(t, PushgateCmd(), "init", "--repo", "Acme/Widget", "--policy", policy, "--ci", "github", "--admission", admission, "--plan")
	if err != nil {
		t.Fatalf("init --plan: %v\n%s", err, out)
	}
	for _, want := range []string{
		"Needs approval (1 page, 1 passkey):",
		"connect     github.com/acme/widget",
		"agent       coding agent signing identity, github.com/acme/widget only, 8h0m0s",
		"policy      sign and publish widget v1",
		"assign      widget v1 on github.com/acme/widget, mode warn",
		"ci trust    github workflow identity for github.com/acme/widget, read",
		"admission   sign the CI admission policy",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("plan lacks %q:\n%s", want, out)
		}
	}
}

func TestPushgateInitPlanJSON(t *testing.T) {
	policy, admission := writeInitFixture(t)
	out, err := runCmd(t, PushgateCmd(), "init", "--repo", "acme/widget", "--policy", policy, "--ci", "github", "--admission", admission, "--plan", "--json")
	if err != nil {
		t.Fatalf("init --plan --json: %v\n%s", err, out)
	}
	var doc struct {
		Version       string      `json:"version"`
		LedgerRead    *bool       `json:"ledger_read"`
		ApprovalPages int         `json:"approval_pages"`
		Grants        []initGrant `json:"grants"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("not one JSON document: %v\n%s", err, out)
	}
	if doc.Version != "v1" || doc.ApprovalPages != 1 || len(doc.Grants) != 6 {
		t.Fatalf("plan = %+v", doc)
	}
	// The count is a fresh-tenant estimate until the platform answers; a
	// caller must be able to tell.
	if doc.LedgerRead == nil || *doc.LedgerRead {
		t.Fatalf("ledger_read = %v, want false", doc.LedgerRead)
	}
	// Each digest is the digest of the file it names, not the other one.
	policySum, admissionSum := fileSHA256Hex(t, policy), fileSHA256Hex(t, admission)
	for _, g := range doc.Grants {
		switch g.Kind {
		case initGrantPublish, initGrantAssign:
			if g.PolicySHA256 != policySum || g.AdmissionSHA256 != "" {
				t.Errorf("%s grant digests = %q/%q, want policy %q", g.Kind, g.PolicySHA256, g.AdmissionSHA256, policySum)
			}
		case initGrantAdmission:
			if g.AdmissionSHA256 != admissionSum || g.PolicySHA256 != "" {
				t.Errorf("admission grant digests = %q/%q, want admission %q", g.PolicySHA256, g.AdmissionSHA256, admissionSum)
			}
		}
	}
}

func fileSHA256Hex(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // test fixture
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// A policy path that is not a regular file (a FIFO would block forever) or
// is larger than any policy is refused before it is read whole.
func TestPushgateInitRefusesIrregularAndHugeFiles(t *testing.T) {
	_, admission := writeInitFixture(t)
	dir := t.TempDir()
	huge := filepath.Join(dir, "huge.json")
	body := append([]byte(`{"x":"`), make([]byte, initMaxPolicyBytes)...)
	for i := 6; i < len(body); i++ {
		body[i] = 'a'
	}
	body = append(body, '"', '}')
	if err := os.WriteFile(huge, body, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{"directory": dir, "huge": huge} {
		if out, err := runCmd(t, PushgateCmd(), "init", "--plan", "--repo", "acme/widget", "--policy", path, "--ci", "github", "--admission", admission); err == nil {
			t.Errorf("%s policy accepted\n%s", name, out)
		}
	}
}

// init never approves anything itself: without --plan it stops, because the
// one-page approval is the platform's, and nothing local stands in for it.
func TestPushgateInitWithoutPlanApprovesNothing(t *testing.T) {
	policy, admission := writeInitFixture(t)
	_, err := runCmd(t, PushgateCmd(), "init", "--repo", "acme/widget", "--policy", policy, "--ci", "github", "--admission", admission)
	if err == nil || !strings.Contains(err.Error(), "--plan") {
		t.Fatalf("init without --plan: err = %v, want a refusal naming --plan", err)
	}
	// A bare init names --plan first, not a missing flag it would need later.
	if _, err := runCmd(t, PushgateCmd(), "init"); err == nil || !strings.Contains(err.Error(), "--plan") {
		t.Fatalf("bare init: err = %v, want a refusal naming --plan", err)
	}
}

func TestPushgateInitRefusesBadInput(t *testing.T) {
	policy, admission := writeInitFixture(t)
	dir := t.TempDir()
	bad := map[string]string{"null.json": "null", "array.json": "[]", "string.json": `"x"`, "number.json": "1", "garbage.json": "{"}
	for name, body := range bad {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cases := map[string][]string{
		"policy file missing":   {"--repo", "acme/widget", "--policy", admission + ".missing"},
		"ttl not whole seconds": {"--repo", "acme/widget", "--policy", policy, "--ttl", "15m0.5s"},
		"admission is null":     {"--repo", "acme/widget", "--policy", policy, "--ci", "github", "--admission", filepath.Join(dir, "null.json")},
		"repo with a path":      {"--repo", "acme/widget/x", "--policy", policy},
		"repo on another forge": {"--repo", "gitlab.com/acme/widget", "--policy", policy},
		"no policy":             {"--repo", "acme/widget"},
		"unknown mode":          {"--repo", "acme/widget", "--policy", policy, "--mode", "enforce"},
		"ttl too short":         {"--repo", "acme/widget", "--policy", policy, "--ttl", "1m"},
		"ttl too long":          {"--repo", "acme/widget", "--policy", policy, "--ttl", "200h"},
		"release with a space":  {"--repo", "acme/widget", "--policy", policy, "--release", "my gate"},
		"tag with a colon":      {"--repo", "acme/widget", "--policy", policy, "--tag", "v:1"},
		"ci other than github":  {"--repo", "acme/widget", "--policy", policy, "--ci", "gitlab", "--admission", admission},
		"ci without admission":  {"--repo", "acme/widget", "--policy", policy, "--ci", "github"},
		"admission without ci":  {"--repo", "acme/widget", "--policy", policy, "--admission", admission},
	}
	for name := range bad {
		cases["policy is "+name] = []string{"--repo", "acme/widget", "--policy", filepath.Join(dir, name)}
	}
	for name, args := range cases {
		args := append([]string{"init", "--plan"}, args...)
		if out, err := runCmd(t, PushgateCmd(), args...); err == nil {
			t.Errorf("%s: accepted\n%s", name, out)
		}
	}
}

// A plan that could not be written is not a plan: a full disk or a closed
// pipe fails the command instead of reporting success with a partial bundle.
func TestPushgateInitPlanWriteFailureFails(t *testing.T) {
	policy, admission := writeInitFixture(t)
	for _, asJSON := range []bool{false, true} {
		cmd := pushgateInitCmd()
		cmd.SetOut(failingWriter{})
		cmd.SetErr(failingWriter{})
		args := []string{"--repo", "acme/widget", "--policy", policy, "--ci", "github", "--admission", admission, "--plan"}
		if asJSON {
			args = append(args, "--json")
		}
		cmd.SetArgs(args)
		if err := cmd.Execute(); err == nil {
			t.Errorf("json=%v: a failed write reported success", asJSON)
		}
	}
}

// The connect item's required checks travel as one comma-joined string so the
// grant stays comparable with == (pendingGrants relies on it), and they are
// shown, not implied: an item that differs in them is a different grant.
func TestInitGrantConnectCarriesItsChecksAndStaysComparable(t *testing.T) {
	a := initGrant{Kind: initGrantConnect, Repo: "github.com/acme/api", Mode: "warn", Presets: "agent-metadata,git-metadata,signed"}
	b := a
	if a != b {
		t.Fatal("equal grants compare unequal")
	}
	b.Presets = "signed"
	if a == b {
		t.Fatal("grants that differ in required checks compare equal")
	}
	raw, err := json.Marshal(a)
	if err != nil || !strings.Contains(string(raw), `"presets":"agent-metadata,git-metadata,signed"`) {
		t.Fatalf("json %s, err %v", raw, err)
	}
	if got := pendingGrants([]initGrant{a}, []initGrant{b}); len(got) != 1 {
		t.Fatalf("a granted connect with other checks must stay pending, got %v", got)
	}
}
