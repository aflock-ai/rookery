// jade:ring local

package enclavekey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/agentdevicekey"
)

// The seam the exchange relies on: Generate then Open gives a crypto.Signer
// whose Public is the generated P-256 key and whose ES256 proof verifies.
func TestGeneratedKeyOpensAndSignsAnES256ProofThatVerifies(t *testing.T) {
	h := startFake(t, "ok")
	dir := t.TempDir()
	pub, err := Generate(h, dir)
	if err != nil {
		t.Fatal(err)
	}
	k, err := Open(h, dir)
	if err != nil {
		t.Fatal(err)
	}
	var signer crypto.Signer = k
	if !signer.Public().(*ecdsa.PublicKey).Equal(pub) {
		t.Fatal("Open's public key is not the generated one")
	}
	digest := sha256.Sum256([]byte("nonce"))
	sig, err := signer.Sign(nil, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		t.Fatal("signature does not verify")
	}
	if _, err := agentdevicekey.SignCompactES256(signer, "dpop+jwt", []byte(`{}`)); err != nil {
		t.Fatalf("SignCompactES256: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, agentdevicekey.FileName))
	if err != nil {
		t.Fatal(err)
	}
	var f file
	if err := json.Unmarshal(raw, &f); err != nil || f.Custody != Custody || f.Version != fileVersion {
		t.Fatalf("store file %s: custody %q version %d err %v", raw, f.Custody, f.Version, err)
	}
	if st, err := os.Stat(filepath.Join(dir, agentdevicekey.FileName)); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("store file mode %v err %v; want 0600", st.Mode().Perm(), err)
	}
}

func TestGenerateNeverReplacesAStoredKey(t *testing.T) {
	h := startFake(t, "ok")
	dir := t.TempDir()
	if _, err := Generate(h, dir); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, agentdevicekey.FileName))
	if _, err := Generate(h, dir); !errors.Is(err, agentdevicekey.ErrExists) {
		t.Fatalf("second Generate: %v, want ErrExists", err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, agentdevicekey.FileName))
	if string(before) != string(after) {
		t.Fatal("the stored key changed")
	}
}

func writeStore(t *testing.T, dir string, f file) {
	t.Helper()
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, agentdevicekey.FileName), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestOpenRefusesAStoreOfAnotherCustodyOrVersion(t *testing.T) {
	h := startFake(t, "ok")
	for _, f := range []file{{Version: 1, Custody: "tpm"}, {Version: 2, Custody: Custody}, {Version: 1, Custody: ""}} {
		dir := t.TempDir()
		writeStore(t, dir, f)
		if _, err := Open(h, dir); err == nil || !strings.Contains(err.Error(), "custody") {
			t.Errorf("Open of version %d custody %q: %v, want a custody refusal", f.Version, f.Custody, err)
		}
	}
}

// A store whose public key is not the one the Enclave derives from its key
// data (a hand-edited or spliced file) is refused before any signature.
func TestOpenRefusesAStoredPublicKeyTheEnclaveDoesNotHold(t *testing.T) {
	h := startFake(t, "ok")
	a, b := t.TempDir(), t.TempDir()
	if _, err := Generate(h, a); err != nil {
		t.Fatal(err)
	}
	if _, err := Generate(h, b); err != nil {
		t.Fatal(err)
	}
	var fa, fb file
	ra, _ := os.ReadFile(filepath.Join(a, agentdevicekey.FileName))
	rb, _ := os.ReadFile(filepath.Join(b, agentdevicekey.FileName))
	_ = json.Unmarshal(ra, &fa)
	_ = json.Unmarshal(rb, &fb)
	fa.PublicKey = fb.PublicKey
	spliced := t.TempDir()
	writeStore(t, spliced, fa)
	if _, err := Open(h, spliced); err == nil || !strings.Contains(err.Error(), "not the stored public key") {
		t.Fatalf("Open of a spliced store: %v", err)
	}
}

func TestOpenRefusesKeyDataTheEnclaveRejects(t *testing.T) {
	h := startFake(t, "ok")
	dir := t.TempDir()
	if _, err := Generate(h, dir); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, agentdevicekey.FileName))
	var f file
	_ = json.Unmarshal(raw, &f)
	f.KeyData = []byte("from another mac")
	writeStore(t, dir, f)
	var he *helperError
	if _, err := Open(h, dir); !errors.As(err, &he) || he.Code != "key_invalid" {
		t.Fatalf("Open with foreign key data: %v, want the helper's key_invalid", err)
	}
}

// §3.4: a helper that signs with any key but the stored one is caught here,
// with its cause, not by the platform's uniform 401.
func TestSignRefusesAHelperThatSignsWithAnotherKey(t *testing.T) {
	h := startFake(t, "wrong-key")
	dir := t.TempDir()
	if _, err := Generate(h, dir); err != nil {
		t.Fatal(err)
	}
	k, err := Open(h, dir)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("nonce"))
	if _, err := k.Sign(nil, digest[:], crypto.SHA256); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("Sign: %v, want a verification refusal", err)
	}
}

func TestSignRefusesAnythingButASHA256Digest(t *testing.T) {
	h := startFake(t, "ok")
	dir := t.TempDir()
	if _, err := Generate(h, dir); err != nil {
		t.Fatal(err)
	}
	k, err := Open(h, dir)
	if err != nil {
		t.Fatal(err)
	}
	d := sha256.Sum256(nil)
	for name, c := range map[string]struct {
		digest []byte
		opts   crypto.SignerOpts
	}{"sha384": {make([]byte, 48), crypto.SHA384}, "short": {d[:31], crypto.SHA256}, "nil opts": {d[:], nil}} {
		if _, err := k.Sign(nil, c.digest, c.opts); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
}
