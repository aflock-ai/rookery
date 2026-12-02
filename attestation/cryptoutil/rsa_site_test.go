// jade:ring local

package cryptoutil

import (
	"crypto/rand"
	"crypto/rsa"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

// Each verification is counted under the site that made it, the per-site
// counts sum to RSAVerifications, and every declared site is listed whether or
// not it has verified anything yet (#24608: the metric names who a refusal
// below the floor would break).
func TestRSAVerificationsBySite(t *testing.T) {
	a := NewRSASite("test-site-a")
	b := NewRSASite("test-site-b")
	idle := NewRSASite("test-site-idle")
	require.Equal(t, a, NewRSASite("test-site-a"), "declaring a site twice names one site")
	for _, s := range []RSASite{a, b, idle} {
		require.True(t, slices.Contains(RSASites(), s.Name()), "%s is listed", s.Name())
	}

	priv, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // a below-floor key is the point
	require.NoError(t, err)
	k := RSAVerifyKind{Bits: 1024, Scheme: SchemeRSAPSS}
	at := func(s RSASite) int64 {
		return RSAVerificationsBySite()[RSASiteVerifyKind{Site: s.Name(), RSAVerifyKind: k}]
	}
	beforeA, beforeB, beforeAll := at(a), at(b), RSAVerifications()[k]

	ObserveRSAVerify(a, &priv.PublicKey, SchemeRSAPSS)
	ObserveRSAVerify(a, &priv.PublicKey, SchemeRSAPSS)
	ObserveRSAVerify(b, &priv.PublicKey, SchemeRSAPSS)

	require.Equal(t, beforeA+2, at(a))
	require.Equal(t, beforeB+1, at(b))
	require.Zero(t, at(idle))
	require.Equal(t, beforeAll+3, RSAVerifications()[k], "the all-sites total still counts every verification")
}

// A site's name becomes a metric label, so it must name something.
func TestNewRSASiteRefusesAnEmptyName(t *testing.T) {
	require.Panics(t, func() { NewRSASite("") })
}
