// jade:ring local

package cryptoutil

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/stretchr/testify/require"
)

type warnRecorder struct {
	log.SilentLogger
	mu    sync.Mutex
	lines []string
}

func (r *warnRecorder) Warn(args ...interface{}) {
	r.mu.Lock()
	r.lines = append(r.lines, fmt.Sprint(args...))
	r.mu.Unlock()
}

func (r *warnRecorder) Warnf(format string, args ...interface{}) {
	r.Warn(fmt.Sprintf(format, args...))
}

func recordWarnings(t *testing.T) *warnRecorder {
	t.Helper()
	prev := log.GetLogger()
	r := &warnRecorder{}
	log.SetLogger(r)
	log.ResetWarnEvery()
	t.Cleanup(func() { log.SetLogger(prev); log.ResetWarnEvery() })
	return r
}

// withRSAFloor sets the process floor for one test and puts the old one back.
// The floor is process-wide, so a test that calls it must not run in parallel.
func withRSAFloor(t *testing.T, bits int) {
	t.Helper()
	prev := minRSABits.Load()
	require.NoError(t, SetMinRSABits(bits))
	t.Cleanup(func() { minRSABits.Store(prev) })
}

// signedBy signs data with a fresh key of bits under one scheme and returns
// the signature and the verifier for that key and scheme.
func signedBy(t *testing.T, bits int, pkcs1 bool, data []byte) ([]byte, *RSAVerifier) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	require.NoError(t, err)
	if pkcs1 {
		digest, err := Digest(bytes.NewReader(data), crypto.SHA256)
		require.NoError(t, err)
		sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest)
		require.NoError(t, err)
		return sig, NewRSAVerifierWithOptions(&priv.PublicKey, crypto.SHA256, WithPKCS1v15())
	}
	sig, err := NewRSASigner(priv, crypto.SHA256).Sign(bytes.NewReader(data))
	require.NoError(t, err)
	return sig, NewRSAVerifier(&priv.PublicKey, crypto.SHA256)
}

// TestRSAVerifyBelowFloorIsRefused (#24608): a signature that verifies under a
// 1024- or 1536-bit key is refused with ErrRSABelowFloor, under either scheme,
// and still counted, so the metrics say who the floor refuses; the refusal
// warns once per kind, not once per call. A 2048-bit key's signature verifies
// and never warns. A signature that fails is neither counted nor reported as
// a floor refusal.
func TestRSAVerifyBelowFloorIsRefused(t *testing.T) {
	w := recordWarnings(t)
	data := []byte("rsa floor")
	for _, tc := range []struct {
		bits    int
		pkcs1   bool
		scheme  string
		refused bool
	}{
		{1024, false, SchemeRSAPSS, true},
		{1024, true, SchemeRSAPKCS1v15, true},
		{1536, false, SchemeRSAPSS, true},
		{1536, true, SchemeRSAPKCS1v15, true},
		{2048, false, SchemeRSAPSS, false},
		{2048, true, SchemeRSAPKCS1v15, false},
	} {
		sig, v := signedBy(t, tc.bits, tc.pkcs1, data)
		kind := RSAVerifyKind{Bits: tc.bits, Scheme: tc.scheme}
		before := RSAVerifications()[kind]
		for range 2 {
			err := v.Verify(bytes.NewReader(data), sig)
			if tc.refused {
				require.ErrorIs(t, err, ErrRSABelowFloor, "%+v", kind)
			} else {
				require.NoError(t, err, "%+v", kind)
			}
		}
		err := v.Verify(bytes.NewReader([]byte("other data")), sig)
		require.Error(t, err)
		require.NotErrorIs(t, err, ErrRSABelowFloor, "a bad signature is a bad signature, whatever the key size")
		require.Equal(t, before+2, RSAVerifications()[kind], "%+v: want the two verified signatures counted, not the failed one", kind)

		warned := 0
		for _, l := range w.lines {
			if strings.Contains(l, "below floor refused") && strings.Contains(l, fmt.Sprintf("modulus_bits=%d", tc.bits)) && strings.Contains(l, "scheme="+tc.scheme) {
				warned++
			}
		}
		want := 0
		if tc.refused {
			want = 1
		}
		require.Equal(t, want, warned, "%+v warnings", kind)
	}
}

// TestRSAVerifyFloorFollowsConfiguration: the floor is the configured one.
// Raised to 3072 it refuses a 2048-bit key; set back to 1024 (the undo) it
// admits a 1024-bit key; below 1024 it is an error and the floor is unchanged.
func TestRSAVerifyFloorFollowsConfiguration(t *testing.T) {
	data := []byte("configured floor")
	sig2048, v2048 := signedBy(t, 2048, false, data)
	sig1024, v1024 := signedBy(t, 1024, true, data)

	require.Equal(t, DefaultMinRSABits, MinRSABits())
	t.Run("raised", func(t *testing.T) {
		withRSAFloor(t, 3072)
		require.ErrorIs(t, v2048.Verify(bytes.NewReader(data), sig2048), ErrRSABelowFloor)
	})
	t.Run("lowest", func(t *testing.T) {
		withRSAFloor(t, LowestMinRSABits)
		require.NoError(t, v1024.Verify(bytes.NewReader(data), sig1024))
	})
	for _, bits := range []int{-1, 0, 512, 1023} {
		require.Error(t, SetMinRSABits(bits), "%d", bits)
		require.Equal(t, DefaultMinRSABits, MinRSABits(), "a refused floor of %d changes nothing", bits)
	}
	require.ErrorIs(t, v1024.Verify(bytes.NewReader(data), sig1024), ErrRSABelowFloor)
}

// TestRSAVerifyOneSchemePerKey (#24608): a verifier accepts the one scheme it
// was built for. A PSS verifier refuses a PKCS#1 v1.5 signature by the same
// key, and a PKCS#1 v1.5 verifier refuses a PSS one.
func TestRSAVerifyOneSchemePerKey(t *testing.T) {
	data := []byte("one scheme")
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	digest, err := Digest(bytes.NewReader(data), crypto.SHA256)
	require.NoError(t, err)
	pkcs1Sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest)
	require.NoError(t, err)
	pssSig, err := NewRSASigner(priv, crypto.SHA256).Sign(bytes.NewReader(data))
	require.NoError(t, err)

	pss := NewRSAVerifier(&priv.PublicKey, crypto.SHA256)
	pkcs1 := NewRSAVerifierWithOptions(&priv.PublicKey, crypto.SHA256, WithPKCS1v15())
	require.NoError(t, pss.Verify(bytes.NewReader(data), pssSig))
	require.NoError(t, pkcs1.Verify(bytes.NewReader(data), pkcs1Sig))
	err = pss.Verify(bytes.NewReader(data), pkcs1Sig)
	require.Error(t, err, "PSS key presented with a PKCS#1 v1.5 signature")
	require.False(t, errors.Is(err, ErrRSABelowFloor))
	require.Error(t, pkcs1.Verify(bytes.NewReader(data), pssSig), "PKCS#1 v1.5 key presented with a PSS signature")
}
