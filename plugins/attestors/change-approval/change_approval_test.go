// jade:ring local

package changeapproval

import (
	"crypto"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	ca "github.com/aflock-ai/rookery/attestation/changeapproval"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

var fixed = time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)

func configured(t *testing.T, dir string) *Attestor {
	t.Helper()
	a := New()
	a.now = func() time.Time { return fixed }
	a.Repository = "github.com/acme/api"
	a.BaseCommit = strings.Repeat("a", 40)
	a.HeadCommit = strings.Repeat("b", 40)
	a.ChangesDigest = strings.Repeat("c", 64)
	a.ReleaseDigest = strings.Repeat("d", 64)
	a.SignerEmail = "alice@example.com"
	file := filepath.Join(dir, "wps.json")
	if err := os.WriteFile(file, []byte(`[{"id":"w1","path":"internal/auth/session.go","category":"authn"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	a.cfgWatchpoints = "wps.json"
	return a
}

func attest(t *testing.T, a *Attestor, dir string, human bool) error {
	t.Helper()
	opts := []attestation.AttestationContextOption{attestation.WithWorkingDir(dir)}
	if human {
		opts = append(opts, attestation.WithHumanSigner())
	}
	ctx, err := attestation.NewContext(Name, []attestation.Attestor{a}, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return a.Attest(ctx)
}

func TestAPersonApprovesAnExactChange(t *testing.T) {
	dir := t.TempDir()
	a := configured(t, dir)
	if err := attest(t, a, dir, true); err != nil {
		t.Fatal(err)
	}
	if a.Decision != ca.DecisionApprove || !a.ApprovedAt.Equal(fixed) || len(a.Watchpoints) != 1 || a.Watchpoints[0].Category != "authn" {
		t.Fatalf("predicate %+v", a.Predicate)
	}
	subj := a.Subjects()
	head := subj["commitsha:"+strings.Repeat("b", 40)]
	if head[cryptoutil.DigestValue{Hash: crypto.SHA1}] != strings.Repeat("b", 40) {
		t.Fatalf("head subject %v", subj)
	}
	if _, ok := subj["changes:"+strings.Repeat("c", 64)]; !ok {
		t.Fatalf("changes subject missing: %v", subj)
	}
}

// An enrolled agent, a stored key or a login session never signs an
// approval: without --human the run is refused before anything is read.
func TestOnlyTheHumanLoginSigns(t *testing.T) {
	dir := t.TempDir()
	a := configured(t, dir)
	a.cfgWatchpoints = "does-not-exist.json"
	if err := attest(t, a, dir, false); !errors.Is(err, ErrNotHuman) {
		t.Fatalf("got %v, want ErrNotHuman", err)
	}
}

func TestEveryRequiredFieldIsRequired(t *testing.T) {
	for name, clear := range map[string]func(*Attestor){
		"repository":     func(a *Attestor) { a.Repository = "" },
		"base":           func(a *Attestor) { a.BaseCommit = "" },
		"head":           func(a *Attestor) { a.HeadCommit = "" },
		"changes digest": func(a *Attestor) { a.ChangesDigest = "" },
		"release digest": func(a *Attestor) { a.ReleaseDigest = "" },
		"signer email":   func(a *Attestor) { a.SignerEmail = "" },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			a := configured(t, dir)
			clear(a)
			if err := attest(t, a, dir, true); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestA256BitHeadIsASha256Subject(t *testing.T) {
	a := New()
	a.HeadCommit = strings.Repeat("e", 64)
	if got := a.Subjects()["commitsha:"+strings.Repeat("e", 64)]; got[cryptoutil.DigestValue{Hash: crypto.SHA256}] == "" {
		t.Fatalf("subject %v", got)
	}
}
