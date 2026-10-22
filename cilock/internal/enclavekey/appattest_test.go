// jade:ring local

package enclavekey

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"
)

// App Attest through the helper (judge docs/design/planned/macos-app-attest.md
// §6). An unsupported helper is ErrNoAppAttest, which cilock turns into a
// claimed enrollment with a warning; anything malformed is a hard error.

func TestAppAttestSendsTheKeyAndChallengeAndReturnsTheEvidence(t *testing.T) {
	h := startFake(t, "app-attest")
	_, keyData, err := h.Create()
	if err != nil {
		t.Fatal(err)
	}
	challenge := bytes.Repeat([]byte{7}, 32)
	keyID, att, err := h.AppAttest(keyData, challenge)
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(append(append([]byte{}, keyData...), challenge...))
	if !bytes.Equal(keyID, want[:]) {
		t.Fatalf("the helper was not asked about this key and challenge")
	}
	if !bytes.Equal(att, append([]byte("att:"), challenge...)) {
		t.Fatalf("attestation = %q", att)
	}
}

func TestAppAttestUnsupportedIsErrNoAppAttest(t *testing.T) {
	for _, mode := range []string{
		"ok",                     // probe does not advertise it: never asked
		"app-attest-unsupported", // advertised, then answered no_app_attest
	} {
		t.Run(mode, func(t *testing.T) {
			h := startFake(t, mode)
			_, keyData, err := h.Create()
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := h.AppAttest(keyData, make([]byte, 32)); !errors.Is(err, ErrNoAppAttest) {
				t.Fatalf("err = %v, want ErrNoAppAttest", err)
			}
			// The helper stays usable: a refusal is not a broken stream.
			if _, _, err := h.Create(); err != nil {
				t.Fatalf("the helper is unusable after the refusal: %v", err)
			}
		})
	}
}

func TestAppAttestRefusesMalformedAnswers(t *testing.T) {
	for mode, want := range map[string]string{
		"app-attest-short-id": "key id is 5 bytes",
		"app-attest-empty":    "attestation is 0 bytes",
	} {
		t.Run(mode, func(t *testing.T) {
			h := startFake(t, mode)
			_, keyData, err := h.Create()
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = h.AppAttest(keyData, make([]byte, 32))
			if err == nil || errors.Is(err, ErrNoAppAttest) || !bytes.Contains([]byte(err.Error()), []byte(want)) {
				t.Fatalf("err = %v, want a hard error containing %q", err, want)
			}
		})
	}
	t.Run("a challenge that is not 32 bytes", func(t *testing.T) {
		h := startFake(t, "app-attest")
		if _, _, err := h.AppAttest([]byte("k"), []byte("short")); err == nil || errors.Is(err, ErrNoAppAttest) {
			t.Fatalf("err = %v, want a hard error", err)
		}
	})
}
