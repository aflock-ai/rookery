// jade:ring local

package evidenceseal

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/algpolicy"
)

func newCountersigner(t *testing.T) (Signer, string) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	s, err := NewFileSigner(writeKeyFile(t, k))
	if err != nil {
		t.Fatal(err)
	}
	spki, _ := x509.MarshalPKIXPublicKey(s.Public())
	return s, KeySHA256(spki)
}

var csCreated = time.Date(2026, 11, 30, 12, 0, 0, 123456789, time.UTC)

func TestCountersignatureBindsEnvelopeBytes(t *testing.T) {
	ctx := context.Background()
	s, pin := newCountersigner(t)
	env := []byte(`{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[{"keyid":"k","sig":"AA=="}]}`)
	rec, err := Countersign(ctx, s, env, csCreated, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cs, err := VerifyCountersignature(env, rec, []string{pin})
	if err != nil {
		t.Fatalf("valid countersignature refused: %v", err)
	}
	if !cs.CreatedAt.Equal(csCreated) || cs.Key.Algorithm != AlgECDSAP384SHA384 {
		t.Fatalf("verified %+v", cs)
	}

	refuse := func(name string, env []byte, rec Countersignature, pins []string) {
		t.Helper()
		if _, err := VerifyCountersignature(env, rec, pins); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Every single-byte change, keyids and whitespace included, is a different envelope.
	for i := range env {
		tampered := bytes.Clone(env)
		tampered[i] ^= 0x01
		refuse(fmt.Sprintf("envelope byte %d flipped", i), tampered, rec, []string{pin})
	}
	refuse("trailing newline", append(bytes.Clone(env), '\n'), rec, []string{pin})
	refuse("key not pinned", env, rec, []string{strings.Repeat("0", 64)})
	refuse("no pins", env, rec, nil)
	later := rec
	later.Statement = strings.Replace(rec.Statement, "created 2026-11-30", "created 2026-10-30", 1)
	refuse("created rewritten", env, later, []string{pin})
	extra := rec
	extra.Statement += "tenant x\n"
	refuse("extra line", env, extra, []string{pin})
	if _, err := ParseStatement([]byte(strings.Replace(rec.Statement, "key "+pin, "key xyz", 1))); err == nil {
		t.Error("parsed a key line that is not a SHA-256")
	}
	other, otherPin := newCountersigner(t)
	swapped := rec
	swapped.PublicKey, _ = x509.MarshalPKIXPublicKey(other.Public())
	refuse("key swapped", env, swapped, []string{pin, otherPin})
	if _, err := Countersign(ctx, s, env, time.Time{}, time.Now()); err == nil {
		t.Error("countersigned with no created_at")
	}
}

func TestDecideWithCountersignaturesAcceptsOriginalOrCountersignature(t *testing.T) {
	ctx := context.Background()
	s, pin := newCountersigner(t)
	env, otherEnv := []byte(`{"envelope":1}`), []byte(`{"envelope":2}`)
	cutoff := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	p := algpolicy.Policy{RetireAfter: map[string]time.Time{"ecdsa-p256-sha256": cutoff}}
	p256 := algpolicy.Key{Algorithm: "ecdsa-p256-sha256"}
	good, _ := Countersign(ctx, s, env, csCreated, csCreated)
	late, _ := Countersign(ctx, s, env, cutoff.Add(time.Hour), cutoff.Add(time.Hour))
	forOther, _ := Countersign(ctx, s, otherEnv, csCreated, csCreated)
	pins := []string{pin}

	for _, tc := range []struct {
		name string
		now  time.Time
		recs []Countersignature
		want bool
	}{
		{"before cutoff, original alone", cutoff.Add(-time.Hour), nil, true},
		{"after cutoff, nothing covers it", cutoff.Add(time.Hour), nil, false},
		{"after cutoff, countersigned before it", cutoff.Add(time.Hour), []Countersignature{good}, true},
		{"after cutoff, countersign created after it", cutoff.Add(2 * time.Hour), []Countersignature{late}, false},
		{"after cutoff, record covers another envelope", cutoff.Add(time.Hour), []Countersignature{forOther}, false},
	} {
		if d := DecideWithCountersignatures(p, p256, tc.now, env, tc.recs, pins); d.Accept != tc.want {
			t.Errorf("%s: accept=%v reason=%q", tc.name, d.Accept, d.Reason)
		}
	}
	if d := DecideWithCountersignatures(p, p256, cutoff.Add(time.Hour), env, []Countersignature{good}, nil); d.Accept {
		t.Error("record by an unpinned key carried a retired signature")
	}
}

// TestDecideStoredBindsBothDigests: a verifier that recorded the bytes'
// gitoid and SHA-384 at read time decides as one holding the bytes, and a
// record must match both digests: either one alone is another envelope.
func TestDecideStoredBindsBothDigests(t *testing.T) {
	s, pin := newCountersigner(t)
	env := []byte(`{"envelope":1}`)
	cutoff := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	p := algpolicy.Policy{RetireAfter: map[string]time.Time{"ecdsa-p256-sha256": cutoff}}
	p256 := algpolicy.Key{Algorithm: "ecdsa-p256-sha256"}
	now := cutoff.Add(time.Hour)
	rec, err := Countersign(context.Background(), s, env, csCreated, csCreated)
	if err != nil {
		t.Fatal(err)
	}
	stored := StoredOf(env)
	if stored.Gitoid != GitoidOf(env) {
		t.Fatal("StoredOf names another gitoid")
	}
	if d := DecideStored(p, p256, now, stored, []Countersignature{rec}, []string{pin}); !d.Accept {
		t.Fatalf("covering record refused: %q", d.Reason)
	}
	otherSHA, otherGitoid := stored, stored
	otherSHA.SHA384[0] ^= 1
	otherGitoid.Gitoid[0] ^= 1
	for name, st := range map[string]Stored{"sha384 differs": otherSHA, "gitoid differs": otherGitoid, "zero": {}} {
		if d := DecideStored(p, p256, now, st, []Countersignature{rec}, []string{pin}); d.Accept {
			t.Errorf("%s: record carried a retired signature", name)
		}
		if _, err := VerifyStoredCountersignature(st, rec, []string{pin}); err == nil {
			t.Errorf("%s: record verified", name)
		}
	}
}
