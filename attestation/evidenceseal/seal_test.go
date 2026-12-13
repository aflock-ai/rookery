// jade:ring local

package evidenceseal

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/gitoid"
	"github.com/digitorus/timestamp"
)

type testTSA struct {
	TSA
	leaf *x509.Certificate
	key  *rsa.PrivateKey
}

func newTestTSA(t *testing.T, name string, bits int) *testTSA {
	t.Helper()
	rootKey, _ := rsa.GenerateKey(rand.Reader, bits)
	now := time.Now()
	rootTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name + " root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := x509.ParseCertificate(rootDER)
	leafKey, _ := rsa.GenerateKey(rand.Reader, bits)
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name + " signer"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, root, &leafKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(leafDER)
	sum := sha256.Sum256(rootDER)
	return &testTSA{
		TSA:  TSA{Name: name, URL: "http://" + name, RootSHA256: hex.EncodeToString(sum[:]), RootPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})},
		leaf: leaf, key: leafKey,
	}
}

func (f *testTSA) stamp(t *testing.T, msg []byte) Timestamp {
	t.Helper()
	d := sha512.Sum384(msg)
	resp, err := (&timestamp.Timestamp{HashAlgorithm: crypto.SHA384, HashedMessage: d[:], Time: time.Now(), Policy: asn1.ObjectIdentifier{1, 2, 3}, AddTSACertificate: true}).CreateResponseWithOpts(f.leaf, f.key, crypto.SHA384)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := TokenFromResponse(resp)
	if err != nil {
		t.Fatal(err)
	}
	return Timestamp{TSA: f.Name, URL: f.URL, Token: tok}
}

func useTSAs(t *testing.T, tsas ...*testTSA) {
	old := TSAs
	TSAs = nil
	for _, x := range tsas {
		TSAs = append(TSAs, x.TSA)
	}
	t.Cleanup(func() { TSAs = old })
}

type sealFixture struct {
	envelopes [][]byte
	tree      *Tree
	bundle    Bundle
	pin       string
	tsas      []*testTSA
	signer    Signer
}

func newSealFixture(t *testing.T) *sealFixture {
	t.Helper()
	f := &sealFixture{}
	gs := make([]Gitoid, 0, 14)
	for i := range 13 {
		e := []byte(fmt.Sprintf(`{"payloadType":"x","payload":"%d"}`, i))
		f.envelopes = append(f.envelopes, e)
		gs = append(gs, GitoidOf(e))
	}
	gs = append(gs, gs[3]) // the same envelope in a second tenant
	f.tree = NewTree(gs)
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	s, err := NewFileSigner(writeKeyFile(t, key))
	if err != nil {
		t.Fatal(err)
	}
	f.signer = s
	spki, _ := x509.MarshalPKIXPublicKey(s.Public())
	f.pin = KeySHA256(spki)
	cp := Checkpoint{Origin: "test", Size: f.tree.Size(), Root: f.tree.Root(), Cutoff: time.Date(2026, 12, 2, 23, 0, 0, 0, time.UTC), Sealed: time.Date(2026, 12, 2, 23, 5, 0, 0, time.UTC), KeySHA256: f.pin}
	sig, err := s.Sign(context.Background(), cp.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	f.tsas = []*testTSA{newTestTSA(t, "tsa-a", 3072), newTestTSA(t, "tsa-b", 3072)}
	useTSAs(t, f.tsas...)
	f.bundle = Bundle{Checkpoint: string(cp.Marshal()), Signature: sig, PublicKey: spki, KeyRef: "file", Timestamps: []Timestamp{f.tsas[0].stamp(t, sig), f.tsas[1].stamp(t, sig)}}
	return f
}

func TestSealRoundTrip(t *testing.T) {
	f := newSealFixture(t)
	if f.tree.Size() != 13 {
		t.Fatalf("size %d, want 13 after de-duplication", f.tree.Size())
	}
	v, err := VerifyBundle(f.bundle, f.pin)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.TSATimes) != 2 {
		t.Fatalf("tsa times %v", v.TSATimes)
	}
	for i, e := range f.envelopes {
		p, err := f.tree.Prove(GitoidOf(e))
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyInclusion(e, v, p); err != nil {
			t.Fatalf("envelope %d: %v", i, err)
		}
	}
	outside := []byte("not sealed")
	if _, err := f.tree.Prove(GitoidOf(outside)); err == nil {
		t.Fatal("proved an unsealed envelope")
	}
	// A proof for a sealed envelope does not carry another envelope.
	p, _ := f.tree.Prove(GitoidOf(f.envelopes[0]))
	if err := VerifyInclusion(outside, v, p); err == nil {
		t.Fatal("borrowed proof accepted")
	}
	p.Gitoid = GitoidOf(outside).String()
	if err := VerifyInclusion(outside, v, p); err == nil {
		t.Fatal("relabelled proof accepted")
	}
}

func TestVerifyTakesSizeFromCheckpoint(t *testing.T) {
	f := newSealFixture(t)
	v, err := VerifyBundle(f.bundle, f.pin)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := f.tree.Prove(GitoidOf(f.envelopes[0]))
	p.Index = v.Checkpoint.Size // one past the end of the sealed tree
	if err := VerifyInclusion(f.envelopes[0], v, p); err == nil {
		t.Fatal("index outside the checkpoint size accepted")
	}
}

func TestVerifyBundleRefuses(t *testing.T) {
	cases := map[string]func(f *sealFixture) (Bundle, string){
		"no pin":    func(f *sealFixture) (Bundle, string) { return f.bundle, "" },
		"wrong pin": func(f *sealFixture) (Bundle, string) { return f.bundle, strings.Repeat("0", 64) },
		"edited size": func(f *sealFixture) (Bundle, string) {
			b := f.bundle
			b.Checkpoint = strings.Replace(b.Checkpoint, "size 13", "size 14", 1)
			return b, f.pin
		},
		"one tsa only": func(f *sealFixture) (Bundle, string) { b := f.bundle; b.Timestamps = b.Timestamps[:1]; return b, f.pin },
		"same tsa twice": func(f *sealFixture) (Bundle, string) {
			b := f.bundle
			b.Timestamps = []Timestamp{b.Timestamps[0], b.Timestamps[0], b.Timestamps[1]}
			return b, f.pin
		},
		"token over other bytes": func(f *sealFixture) (Bundle, string) {
			b := f.bundle
			b.Timestamps = []Timestamp{f.tsas[0].stamp(t, []byte("x")), b.Timestamps[1]}
			return b, f.pin
		},
		"token labelled as other tsa": func(f *sealFixture) (Bundle, string) {
			b := f.bundle
			b.Timestamps = []Timestamp{{TSA: "tsa-b", Token: b.Timestamps[0].Token}, {TSA: "tsa-a", Token: b.Timestamps[1].Token}}
			return b, f.pin
		},
		"swapped key with its own pin": func(f *sealFixture) (Bundle, string) {
			k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			spki, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
			b := f.bundle
			b.PublicKey = spki
			return b, KeySHA256(spki)
		},
	}
	for name, mk := range cases {
		f := newSealFixture(t)
		b, pin := mk(f)
		if _, err := VerifyBundle(b, pin); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestVerifyBundleRefusesRSA2048TSA(t *testing.T) {
	f := newSealFixture(t)
	weak := newTestTSA(t, "tsa-b", 2048)
	useTSAs(t, f.tsas[0], weak)
	b := f.bundle
	b.Timestamps = []Timestamp{b.Timestamps[0], weak.stamp(t, b.Signature)}
	if _, err := VerifyBundle(b, f.pin); err == nil {
		t.Fatal("RSA-2048 TSA chain accepted")
	}
}

func TestCheckpointIsCanonical(t *testing.T) {
	cp := Checkpoint{Origin: "o", Size: 3, Root: bytes.Repeat([]byte{1}, 48), Cutoff: time.Unix(0, 0), Sealed: time.Unix(60, 0), KeySHA256: strings.Repeat("ab", 32)}
	got, err := ParseCheckpoint(cp.Marshal())
	if err != nil || !bytes.Equal(got.Marshal(), cp.Marshal()) {
		t.Fatalf("round trip: %v", err)
	}
	m := string(cp.Marshal())
	for name, bad := range map[string]string{
		"no final newline": strings.TrimSuffix(m, "\n"),
		"extra line":       m + "x\n",
		"double space":     strings.Replace(m, "size 3", "size  3", 1),
		"leading zero":     strings.Replace(m, "size 3", "size 03", 1),
		"swapped lines":    strings.Replace(strings.Replace(m, "cutoff", "SEALED", 1), "sealed", "cutoff", 1),
		"crlf":             strings.ReplaceAll(m, "\n", "\r\n"),
		"zone offset":      strings.Replace(m, "Z\nsealed", "+00:00\nsealed", 1),
		"upper-case key":   strings.Replace(m, "key "+strings.Repeat("ab", 32), "key "+strings.Repeat("AB", 32), 1),
		"other leaf":       strings.Replace(m, "gitoid-sha256/v1", "gitoid-sha256/v2", 1),
	} {
		if _, err := ParseCheckpoint([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestGitoidMatchesRookery(t *testing.T) {
	for _, e := range [][]byte{nil, []byte("x"), bytes.Repeat([]byte("e"), 5000)} {
		want, err := gitoid.New(bytes.NewReader(e), gitoid.WithContentLength(int64(len(e))), gitoid.WithSha256())
		if err != nil {
			t.Fatal(err)
		}
		if got := GitoidOf(e).String(); got != want.String() {
			t.Fatalf("gitoid %s, rookery %s", got, want.String())
		}
	}
}

func TestTreeIgnoresInputOrder(t *testing.T) {
	gs := []Gitoid{GitoidOf([]byte("a")), GitoidOf([]byte("b")), GitoidOf([]byte("c"))}
	a := NewTree(gs)
	b := NewTree([]Gitoid{gs[2], gs[0], gs[1], gs[0]})
	if !bytes.Equal(a.Root(), b.Root()) || a.Size() != 3 || b.Size() != 3 {
		t.Fatal("order or duplicates changed the tree")
	}
	if _, err := ParseGitoid(strings.ToUpper(gs[0].String())); err == nil {
		t.Fatal("upper-case gitoid accepted")
	}
}
