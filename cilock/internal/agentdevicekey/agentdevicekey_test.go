// jade:ring local
package agentdevicekey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/tcp"
)

// openSWTPM starts a software TPM with its own state directory. Two calls are
// two machines: their storage roots differ, so a blob from one cannot load on
// the other. Skipped without swtpm unless NODETPM_REQUIRE_SWTPM=1, as the
// nodetpm and nodesign suites do.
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
			t.Fatalf("swtpm did not come up: %v", err)
		}
	}
}

// The seam the exchange client relies on (hz1, 2026-10-20): a crypto.Signer
// whose Public is a P-256 *ecdsa.PublicKey and whose Sign answers ASN.1 DER
// that ecdsa.VerifyASN1 accepts against that same Public.
func TestGeneratedKeyIsACryptoSignerThatVerifiesAgainstItsOwnPublic(t *testing.T) {
	tpm := openSWTPM(t)
	dir := t.TempDir()
	pub, err := Generate(tpm, dir)
	if err != nil {
		t.Fatal(err)
	}
	k, err := Open(tpm, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	var signer crypto.Signer = k
	got, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok || got.Curve != elliptic.P256() {
		t.Fatalf("Public is %T, want a P-256 *ecdsa.PublicKey", signer.Public())
	}
	if !got.Equal(pub) {
		t.Fatal("the loaded key is not the key Generate registered")
	}
	digest := sha256.Sum256([]byte("exchange nonce"))
	sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.VerifyASN1(got, digest[:], sig) {
		t.Fatal("the signature does not verify against the key's own Public")
	}
	other := sha256.Sum256([]byte("another nonce"))
	if ecdsa.VerifyASN1(got, other[:], sig) {
		t.Fatal("the signature verifies over a digest it was not made for")
	}
}

// The property the long tier rests on: the file alone is nothing. A store
// copied to another machine does not load there.
func TestACopiedStoreDoesNotLoadOnAnotherTPM(t *testing.T) {
	home, thief := openSWTPM(t), openSWTPM(t)
	dir := t.TempDir()
	if _, err := Generate(home, dir); err != nil {
		t.Fatal(err)
	}
	copied := t.TempDir()
	b, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(copied, FileName), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if k, err := Open(thief, copied); err == nil {
		k.Close()
		t.Fatal("a copied device key loaded on a different TPM")
	}
	// And it still loads at home: the refusal is about the TPM, not the bytes.
	k, err := Open(home, copied)
	if err != nil {
		t.Fatalf("the original TPM no longer loads its own key: %v", err)
	}
	k.Close()
}

func TestGenerateNeverReplacesAKeyAndWritesTheStore0600(t *testing.T) {
	tpm := openSWTPM(t)
	dir := t.TempDir()
	first, err := Generate(tpm, dir)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("store mode %v, want 0600", info.Mode().Perm())
	}
	if _, err := Generate(tpm, dir); !errors.Is(err, ErrExists) {
		t.Fatalf("a second Generate answered %v, want ErrExists", err)
	}
	// Neither Generate leaves its temporary name behind: the directory holds
	// the key file and nothing else.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != FileName {
		t.Fatalf("store holds %v, want only %s", entries, FileName)
	}
	k, err := Open(tpm, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	if !k.Public().(*ecdsa.PublicKey).Equal(first) {
		t.Fatal("the stored key changed under a refused second Generate")
	}
}

func TestOpenRefusesATamperedOrForeignStore(t *testing.T) {
	tpm := openSWTPM(t)
	dir := t.TempDir()
	if _, err := Generate(tpm, dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, FileName)
	orig, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f file
	if err := json.Unmarshal(orig, &f); err != nil {
		t.Fatal(err)
	}
	priv, _ := base64.StdEncoding.DecodeString(f.Private)
	priv[len(priv)-1] ^= 1
	for name, mutate := range map[string]func(*file){
		"private blob flipped": func(f *file) { f.Private = base64.StdEncoding.EncodeToString(priv) },
		"another version":      func(f *file) { f.Version = 2 },
		"another custody":      func(f *file) { f.Custody = "secure_enclave" },
		"public not base64":    func(f *file) { f.Public = "!!" },
	} {
		g := f
		mutate(&g)
		b, _ := json.Marshal(g)
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if k, err := Open(tpm, dir); err == nil {
			k.Close()
			t.Errorf("%s: Open accepted the store", name)
		}
	}
	if _, err := Open(tpm, t.TempDir()); err == nil {
		t.Error("Open accepted an empty store")
	}
}

// RFC 7515 Appendix A.3's ES256 key. Its RFC 7638 thumbprint is the vector
// judge-api pins (agent_principal_device_key_test.go), computed outside Go, so
// the thumbprint the human sees on the page equals the one cilock prints.
func TestPublicJWKAndThumbprintMatchThePlatform(t *testing.T) {
	coord := func(s string) *big.Int {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return new(big.Int).SetBytes(b)
	}
	pub := &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     coord("f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"),
		Y:     coord("x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"),
	}
	thumb, err := Thumbprint(pub)
	if err != nil {
		t.Fatal(err)
	}
	if thumb != "oKIywvGUpTVTyxMQ3bwIIeQUudfr_CkLMjCE19ECD-U" {
		t.Fatalf("thumbprint %s", thumb)
	}
	jwk, err := PublicJWK(pub)
	if err != nil {
		t.Fatal(err)
	}
	var members map[string]string
	if err := json.Unmarshal([]byte(jwk), &members); err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(members))
	for n := range members {
		names = append(names, n)
	}
	sort.Strings(names)
	if got := names; len(got) != 4 || got[0] != "crv" || got[1] != "kty" || got[2] != "x" || got[3] != "y" {
		t.Fatalf("JWK members %v: the platform refuses anything but kty, crv, x and y", names)
	}

	// A coordinate with leading zero bytes is still 32 bytes on the wire.
	small := &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(2)}
	jwk, err = PublicJWK(small)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(jwk), &members); err != nil {
		t.Fatal(err)
	}
	if b, _ := base64.RawURLEncoding.DecodeString(members["x"]); len(b) != 32 {
		t.Fatalf("x is %d bytes, want 32", len(b))
	}

	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := PublicJWK(&p384.PublicKey); err == nil {
		t.Fatal("a P-384 key became a JWK the platform would refuse")
	}
	if _, err := Thumbprint("not a key"); err == nil {
		t.Fatal("a non-key has a thumbprint")
	}
}
