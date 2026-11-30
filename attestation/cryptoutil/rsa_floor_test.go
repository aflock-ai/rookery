// jade:ring local

package cryptoutil

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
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

// TestRSAVerifyBelowFloorWarnsAndStillVerifies (#24608, observe phase): each
// verified signature is counted by modulus and scheme; a 1024-bit key's still
// verifies and warns once per scheme, not once per call; a 2048-bit key's never
// warns; a signature that fails is not counted. Enforcement is a later change.
func TestRSAVerifyBelowFloorWarnsAndStillVerifies(t *testing.T) {
	w := recordWarnings(t)
	data := []byte("rsa floor observe")
	digest, err := Digest(bytes.NewReader(data), crypto.SHA256)
	require.NoError(t, err)
	for _, tc := range []struct {
		bits     int
		pkcs1    bool
		scheme   string
		wantWarn int
	}{
		{1024, false, SchemeRSAPSS, 1},
		{1024, true, SchemeRSAPKCS1v15, 1},
		{2048, false, SchemeRSAPSS, 0},
	} {
		priv, err := rsa.GenerateKey(rand.Reader, tc.bits)
		require.NoError(t, err)
		var sig []byte
		var v *RSAVerifier
		if tc.pkcs1 {
			sig, err = rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest)
			v = NewRSAVerifierWithOptions(&priv.PublicKey, crypto.SHA256, WithPKCS1v15())
		} else {
			sig, err = NewRSASigner(priv, crypto.SHA256).Sign(bytes.NewReader(data))
			v = NewRSAVerifier(&priv.PublicKey, crypto.SHA256)
		}
		require.NoError(t, err)

		kind := RSAVerifyKind{Bits: tc.bits, Scheme: tc.scheme}
		before := RSAVerifications()[kind]
		for range 2 {
			require.NoError(t, v.Verify(bytes.NewReader(data), sig), "observe only: %d bits must still verify", tc.bits)
		}
		require.Error(t, v.Verify(bytes.NewReader([]byte("other data")), sig))
		require.Equal(t, before+2, RSAVerifications()[kind], "%+v: want the two verified signatures counted, not the failed one", kind)

		warned := 0
		for _, l := range w.lines {
			if strings.Contains(l, "below floor") && strings.Contains(l, fmt.Sprintf("modulus_bits=%d", tc.bits)) && strings.Contains(l, "scheme="+tc.scheme) {
				warned++
			}
		}
		require.Equal(t, tc.wantWarn, warned, "%+v warnings", kind)
	}
}
