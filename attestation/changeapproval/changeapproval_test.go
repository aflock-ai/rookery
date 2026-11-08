// jade:ring local

package changeapproval

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func good() Predicate {
	return Predicate{
		Repository:    "github.com/acme/api",
		BaseCommit:    strings.Repeat("a", 40),
		HeadCommit:    strings.Repeat("b", 40),
		ChangesDigest: strings.Repeat("c", 64),
		ReleaseDigest: strings.Repeat("d", 64),
		Watchpoints:   []Watchpoint{{ID: "w1", Path: "internal/auth/session.go", Category: "authn"}},
		Decision:      DecisionApprove,
		SignerEmail:   "alice@example.com",
		ApprovedAt:    time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC),
	}
}

func TestValidateAcceptsAWholeApproval(t *testing.T) {
	if err := good().Validate(); err != nil {
		t.Fatal(err)
	}
	p := good()
	p.Watchpoints = []Watchpoint{}
	if err := p.Validate(); err != nil {
		t.Fatalf("an approval naming no watchpoints: %v", err)
	}
}

func TestValidateRefusesEveryBadField(t *testing.T) {
	cases := map[string]func(*Predicate){
		"repository not github":     func(p *Predicate) { p.Repository = "gitlab.com/acme/api" },
		"repository dot":            func(p *Predicate) { p.Repository = "github.com/acme/.." },
		"short base":                func(p *Predicate) { p.BaseCommit = "abc123" },
		"uppercase head":            func(p *Predicate) { p.HeadCommit = strings.Repeat("B", 40) },
		"base equals head":          func(p *Predicate) { p.HeadCommit = p.BaseCommit },
		"changes digest not sha256": func(p *Predicate) { p.ChangesDigest = "sha256:" + strings.Repeat("c", 64) },
		"release digest missing":    func(p *Predicate) { p.ReleaseDigest = "" },
		"reject is not recorded":    func(p *Predicate) { p.Decision = "reject" },
		"no signer email":           func(p *Predicate) { p.SignerEmail = "alice" },
		"no time":                   func(p *Predicate) { p.ApprovedAt = time.Time{} },
		"watchpoint without id":     func(p *Predicate) { p.Watchpoints[0].ID = " " },
		"watchpoint absolute path":  func(p *Predicate) { p.Watchpoints[0].Path = "/etc/passwd" },
		"watchpoint bad category":   func(p *Predicate) { p.Watchpoints[0].Category = "Auth N" },
		"watchpoint listed twice":   func(p *Predicate) { p.Watchpoints = append(p.Watchpoints, p.Watchpoints[0]) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p := good()
			p.Watchpoints = append([]Watchpoint(nil), p.Watchpoints...)
			mutate(&p)
			if err := p.Validate(); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestParseIsStrict(t *testing.T) {
	raw, err := json.Marshal(good())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(raw); err != nil {
		t.Fatalf("round trip: %v", err)
	}
	extra := strings.Replace(string(raw), `"decision"`, `"approver_role":"owner","decision"`, 1)
	if _, err := Parse([]byte(extra)); err == nil {
		t.Fatal("an unknown field was accepted")
	}
	for _, trail := range []string{` {}`, ` []`, ` x`, `{"decision":"approve"}`} {
		if _, err := Parse(append(append([]byte{}, raw...), trail...)); err == nil {
			t.Fatalf("trailing input %q after a valid predicate was accepted", trail)
		}
	}
	if _, err := Parse(append(append([]byte{}, raw...), " \n\t"...)); err != nil {
		t.Fatalf("trailing whitespace refused: %v", err)
	}
}

func TestLoadWatchpoints(t *testing.T) {
	dir := t.TempDir()
	ok := filepath.Join(dir, "ok.json")
	if err := os.WriteFile(ok, []byte(`[{"id":"w1","path":"a.go","category":"authz"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	ws, err := LoadWatchpoints(ok)
	if err != nil || len(ws) != 1 || ws[0].Category != "authz" {
		t.Fatalf("%v %v", ws, err)
	}
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`[{"id":"w1","path":"a.go","category":"authz","note":"x"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadWatchpoints(bad); err == nil {
		t.Fatal("an unknown field was accepted")
	}
	for name, body := range map[string]string{
		"two-arrays": `[] [{"id":"w1","path":"a.go","category":"authz"}]`,
		"trailing":   `[{"id":"w1","path":"a.go","category":"authz"}] x`,
	} {
		f := filepath.Join(dir, name+".json")
		if err := os.WriteFile(f, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadWatchpoints(f); err == nil {
			t.Fatalf("%s: trailing input was accepted", name)
		}
	}
	if ws, err := LoadWatchpoints(""); err != nil || ws == nil || len(ws) != 0 {
		t.Fatalf("no file: %v %v", ws, err)
	}
}
