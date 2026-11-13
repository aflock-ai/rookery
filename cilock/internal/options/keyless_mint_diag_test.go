// jade:ring local

package options

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Rehearsal 5 (run 43286442030): a build step's keyless route minted nothing, the
// failure was logged at Debug, no Fulcio signer was selected, and cilock exited 78
// with only "failed to load any signers". The mint failure is now a warning that
// names its cause, and a transient 503 no longer causes it at all.
func TestKeylessMintFailureIsNamedNotSwallowed(t *testing.T) {
	oldSleep := oidcSleep
	oidcSleep = func(time.Duration) {}
	t.Cleanup(func() { oidcSleep = oldSleep })
	logs := captureLogs(t)

	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer down.Close()
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", down.URL+"/token?api-version=2.0")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "request-bearer-secret")

	cmd, _ := newRunCmd(t)
	if installed, _ := applyWorkflowKeylessFulcioToken(cmd, "https://fulcio.example", "sigstore"); installed {
		t.Fatal("a token endpoint that never answers must not install a signer")
	}
	out := logs.all()
	for _, want := range []string{"no keyless signer", "503"} {
		if !strings.Contains(out, want) {
			t.Errorf("the skip does not name its cause (%q missing):\n%s", want, out)
		}
	}
	if strings.Contains(out, "request-bearer-secret") {
		t.Error("the log carries the token request credential")
	}

	// One 503 then a 200 now yields the token, so the signer is selected.
	var calls int
	flaky := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"value":"header.payload.sig"}`))
	}))
	defer flaky.Close()
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", flaky.URL+"/token?api-version=2.0")
	cmd2, _ := newRunCmd(t)
	if installed, _ := applyWorkflowKeylessFulcioToken(cmd2, "https://fulcio.example", "sigstore"); !installed {
		t.Errorf("a 503 then a 200 must select the keyless signer (requests: %d)", calls)
	}
}
