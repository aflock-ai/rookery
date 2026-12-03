//go:build go1.27

package pkcs7

// Fork-owned (TestifySec, #24619): under the FIPS 140-3 Go Cryptographic
// Module v1.0.0 crypto/mldsa has no working constructor. An ML-DSA SignerInfo
// must then be refused with ErrMLDSAUnavailable, never verified some other
// way, while classical SignerInfos keep verifying.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const fipsChildEnv = "PKCS7_FIPS_V100_CHILD_DIR"

func TestMLDSAFailsClosedUnderFIPS140v100(t *testing.T) {
	if os.Getenv(fipsChildEnv) != "" {
		t.Skip("parent test; this process is the child")
	}
	dir := t.TempDir()
	key, cert := mldsaKey(t, mldsa.MLDSA65())
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecCert := selfSigned(t, ecKey)
	for name, der := range map[string][]byte{
		"mldsa.p7": signWith(t, cert, key, OIDDigestAlgorithmSHA512),
		"ecdsa.p7": signWith(t, ecCert, ecKey, OIDDigestAlgorithmSHA256),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), der, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestMLDSAFIPS140v100Child$", "-v", ".")
	cmd.Env = append(os.Environ(), "GOFIPS140=v1.0.0", "GOWORK=off", fipsChildEnv+"="+dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("GOFIPS140=v1.0.0 child failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "--- PASS: TestMLDSAFIPS140v100Child") {
		t.Fatalf("GOFIPS140=v1.0.0 child did not run:\n%s", out)
	}
	t.Logf("GOFIPS140=v1.0.0 child:\n%s", out)
}

func TestMLDSAFIPS140v100Child(t *testing.T) {
	dir := os.Getenv(fipsChildEnv)
	if dir == "" {
		t.Skip("run by TestMLDSAFailsClosedUnderFIPS140v100 with GOFIPS140=v1.0.0")
	}
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if mldsaAvailable() {
		t.Fatal("ml-dsa reports available under GOFIPS140=v1.0.0; the child did not get the v1.0.0 module")
	}
	if _, err := mldsaSignatureAlgorithm(OIDSignatureMLDSA65); !errors.Is(err, ErrMLDSAUnavailable) {
		t.Fatalf("mldsaSignatureAlgorithm: err = %v, want ErrMLDSAUnavailable", err)
	}
	p7, err := Parse(read("mldsa.p7"))
	if err == nil {
		err = p7.Verify()
	}
	if !errors.Is(err, ErrMLDSAUnavailable) {
		t.Fatalf("ML-DSA SignedData: err = %v, want ErrMLDSAUnavailable", err)
	}
	if !strings.Contains(err.Error(), "ml-dsa is unavailable in this binary") {
		t.Fatalf("error does not say why: %v", err)
	}
	t.Logf("ML-DSA SignedData refused: %v", err)
	// A classical SignerInfo is untouched by the ML-DSA refusal.
	p7, err = Parse(read("ecdsa.p7"))
	if err != nil {
		t.Fatal(err)
	}
	if err := p7.Verify(); err != nil {
		t.Fatalf("ECDSA SignedData under v1.0.0: %v", err)
	}
}
