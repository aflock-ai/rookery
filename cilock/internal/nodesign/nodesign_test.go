// jade:ring local

package nodesign

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/aflock-ai/rookery/cilock/internal/nodetpm"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/tcp"
)

func openSWTPM(t *testing.T) transport.TPM {
	t.Helper()
	bin, err := exec.LookPath("swtpm")
	if err != nil {
		if os.Getenv("NODETPM_REQUIRE_SWTPM") == "1" {
			t.Fatal("swtpm not on PATH and NODETPM_REQUIRE_SWTPM=1")
		}
		t.Skip("swtpm not on PATH")
	}
	port := func() string {
		l, _ := net.Listen("tcp", "127.0.0.1:0")
		defer l.Close()
		_, p, _ := net.SplitHostPort(l.Addr().String())
		return p
	}
	cp, pp := port(), port()
	cmd := exec.Command(bin, "socket", "--tpm2", "--tpmstate", "dir="+t.TempDir(),
		"--server", "type=tcp,bindaddr=127.0.0.1,port="+cp, "--ctrl", "type=tcp,bindaddr=127.0.0.1,port="+pp,
		"--flags", "not-need-init,startup-clear")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		tpm, err := tcp.Open(tcp.Config{CommandAddress: "127.0.0.1:" + cp, PlatformAddress: "127.0.0.1:" + pp})
		if err == nil {
			t.Cleanup(func() { _ = tpm.Close() })
			return tpm
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
}

// loadKey creates and loads a key from tmpl under a fresh SRK.
func loadKey(t *testing.T, tpm transport.TPM, unrestricted bool) *nodetpm.Object {
	t.Helper()
	srk, err := nodetpm.CreateSRK(tpm)
	if err != nil {
		t.Fatal(err)
	}
	defer nodetpm.Flush(tpm, srk)
	tmpl := nodetpm.AKTemplate()
	if unrestricted {
		tmpl = nodetpm.SigningKeyTemplate()
	}
	blob, err := nodetpm.CreateKey(tpm, srk, tmpl)
	if err != nil {
		t.Fatal(err)
	}
	key, err := nodetpm.Load(tpm, srk, blob)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestCryptoSignerSignsSHA256OnlyAndRefusesNonNodeKeys(t *testing.T) {
	tpm := openSWTPM(t)
	key := loadKey(t, tpm, true)
	s, err := NewCryptoSigner(tpm, key)
	if err != nil {
		t.Fatal(err)
	}
	var _ crypto.Signer = s
	d := sha256.Sum256([]byte("payload"))
	sig, err := s.Sign(nil, d[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.VerifyASN1(s.Public().(*ecdsa.PublicKey), d[:], sig) {
		t.Fatal("signature does not verify")
	}
	for _, opts := range []crypto.SignerOpts{nil, crypto.SHA384, crypto.SHA1, crypto.Hash(0)} {
		if _, err := s.Sign(nil, d[:], opts); err == nil {
			t.Errorf("signed with opts %v", opts)
		}
	}
	// The AK is restricted: it is not the node key and must not be accepted.
	if _, err := NewCryptoSigner(tpm, loadKey(t, tpm, false)); err == nil {
		t.Fatal("restricted key accepted as the node signer")
	}
	notFixed := *key
	notFixed.Public.ObjectAttributes.SensitiveDataOrigin = false
	if _, err := NewCryptoSigner(tpm, &notFixed); err == nil {
		t.Fatal("key without sensitiveDataOrigin accepted")
	}
}

func TestSignEnvelopeVerifiesAndCarriesATimestamp(t *testing.T) {
	tpm := openSWTPM(t)
	s, err := NewCryptoSigner(tpm, loadKey(t, tpm, true))
	if err != nil {
		t.Fatal(err)
	}
	ts := timestamp.FakeTimestamper{T: time.Unix(1_760_000_000, 0).UTC()}
	env, err := SignEnvelope(context.Background(), "application/vnd.in-toto+json", strings.NewReader(`{"x":1}`), s, ts)
	if err != nil {
		t.Fatal(err)
	}
	if len(env.Signatures) != 1 || len(env.Signatures[0].Timestamps) != 1 {
		t.Fatalf("want one timestamped signature, got %+v", env.Signatures)
	}
	ver := cryptoutil.NewECDSAVerifier(s.Public().(*ecdsa.PublicKey), crypto.SHA256)
	if _, err := env.Verify(dsse.VerifyWithVerifiers(ver), dsse.VerifyWithTimestampVerifiers(ts)); err != nil {
		t.Fatalf("envelope does not verify: %v", err)
	}
	wantID, _ := ver.KeyID()
	if env.Signatures[0].KeyID != wantID {
		t.Errorf("keyid %q, want %q", env.Signatures[0].KeyID, wantID)
	}
	env.Payload = bytes.Replace(env.Payload, []byte("1"), []byte("2"), 1)
	if _, err := env.Verify(dsse.VerifyWithVerifiers(ver), dsse.VerifyWithTimestampVerifiers(ts)); err == nil {
		t.Fatal("tampered payload verified")
	}
}

type failingTimestamper struct{}

func (failingTimestamper) Timestamp(context.Context, io.Reader) ([]byte, error) {
	return nil, errors.New("tsa down")
}

func TestSignEnvelopeFailsClosedWithoutATimestamp(t *testing.T) {
	tpm := openSWTPM(t)
	s, err := NewCryptoSigner(tpm, loadKey(t, tpm, true))
	if err != nil {
		t.Fatal(err)
	}
	for name, ts := range map[string]timestamp.Timestamper{"nil": nil, "tsa down": failingTimestamper{}} {
		if _, err := SignEnvelope(context.Background(), "t", strings.NewReader("{}"), s, ts); err == nil {
			t.Errorf("%s: envelope signed without a timestamp", name)
		}
	}
}

func TestPlatformTimestamperRequiresHTTPS(t *testing.T) {
	for _, u := range []string{"", "http://tsa.example.com/timestamp", "https://", "ftp://x/y", "tsa.example.com"} {
		if _, err := PlatformTimestamper(u); err == nil {
			t.Errorf("accepted TSA URL %q", u)
		}
	}
	if _, err := PlatformTimestamper("https://platform.testifysec.com/api/v1/timestamp"); err != nil {
		t.Fatal(err)
	}
}
