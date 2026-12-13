// jade:ring local

package evidenceseal

import (
	"os"
	"testing"
	"time"
)

// The testdata tokens are real responses from the live TSAs, requested
// 2026-12-02 23:01Z over SHA-384 of testdata/probe.data.
func readTestdata(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVerifyTokenAcceptsRealPinnedTSAs(t *testing.T) {
	msg := readTestdata(t, "probe.data")
	day := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	for _, name := range []string{"digicert", "sectigo"} {
		at, err := VerifyToken(name, readTestdata(t, name+".token"), msg)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if at.Before(day) || at.After(day.Add(24*time.Hour)) {
			t.Fatalf("%s: time %s", name, at)
		}
	}
}

func TestVerifyTokenRefuses(t *testing.T) {
	msg := readTestdata(t, "probe.data")
	cases := []struct{ name, tsa, token string }{
		{"wrong message", "digicert", "digicert.token"},
		{"token from the other tsa", "sectigo", "digicert.token"},
		{"ecdsa signer under unpinned root", "digicert", "freetsa.token"},
		{"unpinned qualified root", "sectigo", "sectigo-qualified.token"},
		{"unknown tsa", "freetsa", "freetsa.token"},
	}
	for _, c := range cases {
		m := msg
		if c.name == "wrong message" {
			m = []byte("other")
		}
		if _, err := VerifyToken(c.tsa, readTestdata(t, c.token), m); err == nil {
			t.Errorf("%s: accepted", c.name)
		}
	}
}

func TestVerifyTokenRefusesTamperedToken(t *testing.T) {
	msg := readTestdata(t, "probe.data")
	tok := readTestdata(t, "digicert.token")
	// Flip a byte near the end, inside the CMS signature value.
	tok[len(tok)-10] ^= 0xff
	if _, err := VerifyToken("digicert", tok, msg); err == nil {
		t.Fatal("tampered token accepted")
	}
}

func TestPinnedRootsMatchFingerprints(t *testing.T) {
	for _, tsa := range TSAs {
		if _, err := tsa.root(); err != nil {
			t.Fatal(err)
		}
	}
}
