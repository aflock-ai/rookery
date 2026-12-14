package evidenceseal

import (
	"context"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/algpolicy"
)

// CountersignHeader is the first line of a v1 countersign statement
// (docs/design/planned/evidence-countersignature.md).
const CountersignHeader = "judge-evidence-countersign/v1"

// Statement is what a countersignature says about one stored envelope.
type Statement struct {
	Gitoid    Gitoid
	SHA384    [48]byte
	CreatedAt time.Time
	SignedAt  time.Time
	KeySHA256 string
}

// Marshal renders the exact signed bytes.
func (s Statement) Marshal() []byte {
	return []byte(CountersignHeader + "\n" +
		"gitoid-sha256 " + s.Gitoid.String() + "\n" +
		"sha384 " + hex.EncodeToString(s.SHA384[:]) + "\n" +
		"created " + s.CreatedAt.UTC().Format(time.RFC3339Nano) + "\n" +
		"signed " + s.SignedAt.UTC().Format(time.RFC3339) + "\n" +
		"key " + s.KeySHA256 + "\n")
}

// ParseStatement accepts only the exact v1 shape Marshal writes.
func ParseStatement(b []byte) (Statement, error) {
	var s Statement
	vals, err := statementFields(b)
	if err != nil {
		return s, err
	}
	if s.Gitoid, err = ParseGitoid(vals[0]); err != nil {
		return s, err
	}
	d, ok := lowerHex(vals[1], 48)
	if !ok {
		return s, errors.New("countersign sha384 is not 96 lowercase hex digits")
	}
	copy(s.SHA384[:], d)
	if s.CreatedAt, err = time.Parse(time.RFC3339Nano, vals[2]); err != nil || s.CreatedAt.IsZero() {
		return s, fmt.Errorf("countersign created %q is not an RFC 3339 time", vals[2])
	}
	if s.SignedAt, err = time.Parse(time.RFC3339, vals[3]); err != nil {
		return s, fmt.Errorf("countersign signed %q is not an RFC 3339 time", vals[3])
	}
	if _, ok := lowerHex(vals[4], 32); !ok {
		return s, errors.New("countersign key is not 64 lowercase hex digits")
	}
	s.KeySHA256 = vals[4]
	if !slices.Equal(s.Marshal(), b) {
		return s, errors.New("countersign statement is not in canonical form")
	}
	return s, nil
}

// lowerHex decodes s only when it is exactly n bytes as lowercase hex.
func lowerHex(s string, n int) ([]byte, bool) {
	b, err := hex.DecodeString(s)
	return b, err == nil && len(b) == n && hex.EncodeToString(b) == s
}

// statementFields splits a v1 statement into its five values, in order.
func statementFields(b []byte) ([5]string, error) {
	var vals [5]string
	lines := strings.Split(string(b), "\n")
	if len(lines) != 7 || lines[6] != "" || lines[0] != CountersignHeader {
		return vals, errors.New("countersign statement is not the v1 shape")
	}
	for i, name := range []string{"gitoid-sha256", "sha384", "created", "signed", "key"} {
		v, ok := strings.CutPrefix(lines[i+1], name+" ")
		if !ok || v == "" {
			return vals, fmt.Errorf("countersign statement line %d is not %q", i+2, name)
		}
		vals[i] = v
	}
	return vals, nil
}

// Countersignature is the stored and delivered record.
type Countersignature struct {
	Statement string `json:"statement"`
	Signature []byte `json:"signature"`
	PublicKey []byte `json:"public_key"`
}

// Countersign signs a statement over the exact envelope bytes and the
// created_at the store recorded for them.
func Countersign(ctx context.Context, s Signer, envelope []byte, createdAt, now time.Time) (Countersignature, error) {
	if createdAt.IsZero() {
		return Countersignature{}, errors.New("countersign needs the envelope's created_at")
	}
	spki, err := x509.MarshalPKIXPublicKey(s.Public())
	if err != nil {
		return Countersignature{}, err
	}
	st := Statement{Gitoid: GitoidOf(envelope), SHA384: sha512.Sum384(envelope), CreatedAt: createdAt, SignedAt: now.Truncate(time.Second), KeySHA256: KeySHA256(spki)}
	msg := st.Marshal()
	sig, err := s.Sign(ctx, msg)
	if err != nil {
		return Countersignature{}, err
	}
	return Countersignature{Statement: string(msg), Signature: sig, PublicKey: spki}, nil
}

// Stored names the exact bytes of a stored envelope as a countersign record
// binds them. A verifier that does not keep the bytes records this when it
// reads them (StoredOf), and checks records against it.
type Stored struct {
	Gitoid Gitoid
	SHA384 [48]byte
}

// StoredOf is what a record over these exact envelope bytes must name.
func StoredOf(envelope []byte) Stored {
	return Stored{Gitoid: GitoidOf(envelope), SHA384: sha512.Sum384(envelope)}
}

// VerifyCountersignature checks rec against the envelope bytes the verifier
// holds and the pinned countersign keys, and returns what the algorithm
// policy reads. It says nothing about the envelope's own signature.
func VerifyCountersignature(envelope []byte, rec Countersignature, pinnedKeySHA256 []string) (algpolicy.Countersig, error) {
	return VerifyStoredCountersignature(StoredOf(envelope), rec, pinnedKeySHA256)
}

// VerifyStoredCountersignature is VerifyCountersignature against the gitoid
// and SHA-384 of the bytes, recorded when they were read.
func VerifyStoredCountersignature(stored Stored, rec Countersignature, pinnedKeySHA256 []string) (algpolicy.Countersig, error) {
	var out algpolicy.Countersig
	fp := KeySHA256(rec.PublicKey)
	if !slices.Contains(pinnedKeySHA256, fp) {
		return out, fmt.Errorf("countersign key %s is not pinned", fp)
	}
	st, err := ParseStatement([]byte(rec.Statement))
	if err != nil {
		return out, err
	}
	if st.KeySHA256 != fp {
		return out, errors.New("countersign statement names a different key")
	}
	if st.Gitoid != stored.Gitoid || st.SHA384 != stored.SHA384 {
		return out, errors.New("countersignature does not cover these envelope bytes")
	}
	if err = VerifySignature(rec.PublicKey, []byte(rec.Statement), rec.Signature); err != nil {
		return out, err
	}
	pub, err := x509.ParsePKIXPublicKey(rec.PublicKey)
	if err != nil {
		return out, err
	}
	alg, err := KeyAlgorithm(pub)
	if err != nil {
		return out, err
	}
	out.CreatedAt, out.Key.Algorithm = st.CreatedAt, alg
	if k, ok := pub.(*rsa.PublicKey); ok {
		out.Key.RSABits = k.N.BitLen()
	}
	return out, nil
}

// DecideWithCountersignatures is the transition verifier path for an envelope
// whose own signature the caller verified under k: the original is accepted
// while k's algorithm is live, and after its cutoff only when a record that
// verifies against these exact bytes carries it. Records that fail are dropped.
func DecideWithCountersignatures(p algpolicy.Policy, k algpolicy.Key, now time.Time, envelope []byte, recs []Countersignature, pinnedKeySHA256 []string) algpolicy.Decision {
	if len(recs) == 0 {
		return p.Decide(algpolicy.Algorithms, k, now, nil) // nothing to check, so no need to hash the bytes
	}
	return DecideStored(p, k, now, StoredOf(envelope), recs, pinnedKeySHA256)
}

// DecideStored is DecideWithCountersignatures against the gitoid and SHA-384
// of the bytes, recorded when they were read.
func DecideStored(p algpolicy.Policy, k algpolicy.Key, now time.Time, stored Stored, recs []Countersignature, pinnedKeySHA256 []string) algpolicy.Decision {
	var carried []algpolicy.Countersig
	for _, rec := range recs {
		if cs, err := VerifyStoredCountersignature(stored, rec, pinnedKeySHA256); err == nil {
			carried = append(carried, cs)
		}
	}
	return p.Decide(algpolicy.Algorithms, k, now, carried)
}
