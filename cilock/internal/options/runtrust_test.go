// jade:ring local

package options

import (
	"strings"
	"testing"
)

// The upload trust warning (#25156): only a REJECTED answer warns, it names
// what to add and where, and it never claims the envelope will verify.

func TestTrustWarning_RejectedNamesWhatAndWhere(t *testing.T) {
	s := &RunSummary{Trust: &UploadTrust{
		State: UploadTrustRejected,
		Add:   []string{`the CA "CN=court-ca"`},
		Where: "https://judge.example/settings/api-tokens?tab=trust-sources",
	}}
	got := s.TrustWarning()
	for _, want := range []string{
		"warning:", "stored", `the CA "CN=court-ca"`,
		"https://judge.example/settings/api-tokens?tab=trust-sources", "createTrustSource", "GENERIC_PEM",
		"verification reason",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("warning lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "will verify") {
		t.Errorf("a rejection may be the signature's own fault; the warning must not promise a verify:\n%s", got)
	}
}

func TestTrustWarning_OnlyRejectedWarns(t *testing.T) {
	for _, s := range []*RunSummary{{}, {Trust: &UploadTrust{State: UploadTrustVerified}}} {
		if got := s.TrustWarning(); got != "" {
			t.Errorf("trust %+v printed %q, want nothing", s.Trust, got)
		}
	}
	unknown := (&RunSummary{Trust: &UploadTrust{State: UploadTrustUnknown}}).TrustWarning()
	if !strings.HasPrefix(unknown, "note:") || strings.Contains(unknown, "warning") {
		t.Errorf("UNKNOWN prints a note, never a warning: %q", unknown)
	}
}

func TestTrustWarning_SanitizesWhatTheEnvelopeCarried(t *testing.T) {
	s := &RunSummary{Trust: &UploadTrust{State: UploadTrustRejected, Add: []string{"the CA \"x\x1b[31m\""}}}
	if got := s.TrustWarning(); strings.Contains(got, "\x1b") {
		t.Errorf("a terminal escape reached the warning: %q", got)
	}
}
