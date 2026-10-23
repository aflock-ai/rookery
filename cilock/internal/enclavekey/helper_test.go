// jade:ring local

package enclavekey

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func startFake(t *testing.T, mode string) *Helper {
	t.Helper()
	useFakeHelper(t, mode)
	h, err := Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	return h
}

// The §3.2 round trip: create answers a P-256 key and key data, public-key
// derives the same key from that data, and sign answers a DER signature
// that verifies against it.
func TestCreatePublicKeyAndSignRoundTrip(t *testing.T) {
	h := startFake(t, "ok")
	pub, keyData, err := h.Create()
	if err != nil {
		t.Fatal(err)
	}
	again, err := h.PublicKey(keyData)
	if err != nil {
		t.Fatal(err)
	}
	if !again.Equal(pub) {
		t.Fatal("public-key answered another key for the created key data")
	}
	digest := sha256.Sum256([]byte("nonce"))
	point, _ := pub.Bytes()
	sig, err := h.sign(keyData, point, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		t.Fatal("the signature does not verify")
	}
}

func TestAHelperRefusalCarriesItsCodeAndKeepsTheHelperUsable(t *testing.T) {
	h := startFake(t, "ok")
	var he *helperError
	if _, err := h.PublicKey([]byte("from another mac")); !errors.As(err, &he) || he.Code != "key_invalid" {
		t.Fatalf("PublicKey of foreign key data: %v, want the helper's key_invalid", err)
	}
	if _, _, err := h.Create(); err != nil {
		t.Fatalf("a refusal ended the helper: %v", err)
	}
}

func TestCreateRefusesAPublicKeyOffTheCurve(t *testing.T) {
	h := startFake(t, "bad-point")
	if _, _, err := h.Create(); err == nil || !strings.Contains(err.Error(), "not a P-256 point") {
		t.Fatalf("Create: %v", err)
	}
}

func TestStartRefuses(t *testing.T) {
	for mode, want := range map[string]string{
		"v2":         "protocol version 2",
		"no-enclave": ErrNoEnclave.Error(),
	} {
		useFakeHelper(t, mode)
		if _, err := Start(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: Start: %v, want %q", mode, err, want)
		}
	}
}

// The helper is the executable of the bundle beside cilock (design §10): the
// profile that grants App Attest embeds only in a bundle.
func TestHelperPathIsTheBundleBesideCilock(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		t.Fatal(err)
	}
	got, err := helperPath()
	want := filepath.Join(filepath.Dir(self), "cilock-enclave.app", "Contents", "MacOS", "cilock-enclave")
	if err != nil || got != want {
		t.Fatalf("helperPath: %q, %v; want %q", got, err, want)
	}
}

func TestStartRefusesAMissingHelper(t *testing.T) {
	useFakeHelper(t, "ok")
	helperPath = func() (string, error) { return filepath.Join(t.TempDir(), HelperName), nil }
	if _, err := Start(); !errors.Is(err, ErrNoHelper) {
		t.Fatalf("Start: %v, want ErrNoHelper", err)
	}
}

// The signature check runs on the started helper's pid before any request,
// and its refusal is Start's error.
func TestStartRefusesAHelperThatFailsVerification(t *testing.T) {
	useFakeHelper(t, "ok")
	var pid int
	verifyHelper = func(p int) error { pid = p; return errors.New("not ours") }
	if _, err := Start(); err == nil || !strings.Contains(err.Error(), "not ours") {
		t.Fatalf("Start: %v", err)
	}
	if pid == 0 {
		t.Fatal("verifyHelper was not given the helper's pid")
	}
}

// A helper that died, hung, or answered garbage or an undecodable payload is
// never asked again: every later request fails with the first cause.
func TestAHelperThatDiesHangsOrAnswersGarbageStaysFailed(t *testing.T) {
	old := requestTimeout
	requestTimeout = 500 * time.Millisecond
	t.Cleanup(func() { requestTimeout = old })
	for mode, want := range map[string]string{
		"exit-on-sign": "stopped answering",
		"hang":         "no answer in 500ms",
		"garbage":      "no JSON",
		"bad-base64":   `decode the helper's "public-key" answer`,
	} {
		h := startFake(t, mode)
		start := time.Now()
		var err error
		switch mode {
		case "garbage":
			_, _, err = h.Create()
		case "bad-base64":
			_, keyData, cerr := h.Create()
			if cerr != nil {
				t.Fatal(cerr)
			}
			_, err = h.PublicKey(keyData)
		default:
			d := sha256.Sum256(nil)
			_, err = h.sign([]byte("k"), nil, d[:])
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: %v, want %q", mode, err, want)
		}
		if time.Since(start) > 5*time.Second {
			t.Fatalf("%s: took %s", mode, time.Since(start))
		}
		// A later create, which bad-base64, exit-on-sign and hang all answer
		// well, so only the latch can fail it there.
		if _, _, later := h.Create(); later == nil || later.Error() != err.Error() {
			t.Fatalf("%s: a later request: %v, want the first failure", mode, later)
		}
	}
}
