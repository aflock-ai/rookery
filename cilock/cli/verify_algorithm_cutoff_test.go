// jade:ring local

package cli

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/evidenceseal"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/policy"
	metav1 "github.com/aflock-ai/rookery/attestation/policy/metav1"
	"github.com/aflock-ai/rookery/attestation/slsa"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/stretchr/testify/require"
)

// The platform's verify door decides under its own algorithm policy, so a
// cutoff or pin given here is refused there rather than silently ignored.
func TestPlatformModeConflictsNamesAlgorithmCutoff(t *testing.T) {
	never := func(string) bool { return false }
	for _, vo := range []options.VerifyOptions{
		{AlgorithmRetireAfter: []string{"ecdsa-p256-sha256=2027-01-01T00:00:00Z"}},
		{CountersignKeySHA256: []string{strings.Repeat("ab", 32)}},
	} {
		require.Contains(t, platformModeConflicts(&vo, never), "--algorithm-retire-after/--countersign-key-sha256")
	}
}

// TestAlgorithmCutoffFlags walks the flag value space: no cutoff is no gate,
// and every malformed cutoff or pin is refused before any evidence is read.
func TestAlgorithmCutoffFlags(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	g, err := algorithmCutoffFromFlags(nil, nil)
	require.NoError(t, err)
	require.Nil(t, g, "no cutoff, no gate")
	g, err = algorithmCutoffFromFlags([]string{"ecdsa-p256-sha256=2027-01-01T00:00:00Z"}, []string{pin})
	require.NoError(t, err)
	require.Equal(t, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), g.Policy.RetireAfter["ecdsa-p256-sha256"])
	require.Equal(t, []string{pin}, g.Pins)
	for name, tc := range map[string]struct{ retire, pins []string }{
		"pins without a cutoff": {nil, []string{pin}},
		"no equals sign":        {[]string{"ecdsa-p256-sha256"}, nil},
		"unregistered id":       {[]string{"ecdsa-p255-sha256=2027-01-01T00:00:00Z"}, nil},
		"empty id":              {[]string{"=2027-01-01T00:00:00Z"}, nil},
		"not RFC 3339":          {[]string{"ecdsa-p256-sha256=2027-01-01"}, nil},
		"empty time":            {[]string{"ecdsa-p256-sha256="}, nil},
		"id given twice":        {[]string{"ecdsa-p256-sha256=2027-01-01T00:00:00Z", "ecdsa-p256-sha256=2028-01-01T00:00:00Z"}, nil},
		"pin uppercase":         {[]string{"ed25519=2027-01-01T00:00:00Z"}, []string{strings.ToUpper(pin)}},
		"pin short":             {[]string{"ed25519=2027-01-01T00:00:00Z"}, []string{pin[:63]}},
		"pin long":              {[]string{"ed25519=2027-01-01T00:00:00Z"}, []string{pin + "a"}},
		"pin not hex":           {[]string{"ed25519=2027-01-01T00:00:00Z"}, []string{strings.Repeat("zz", 32)}},
	} {
		_, err := algorithmCutoffFromFlags(tc.retire, tc.pins)
		require.Error(t, err, name)
	}
}

// writeKeyPEM writes key as a PKCS#8 PEM and returns the path.
func writeKeyPEM(t *testing.T, dir, name string, key *ecdsa.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600))
	return p
}

// TestVerifyAlgorithmCutoffCountersign is #25757's done-when: a P-256
// envelope fetched from Archivista passes `cilock verify` past a P-256 cutoff
// only with a pinned record covering its exact stored bytes made before the
// cutoff. No record, a late record, a record for other bytes, an unpinned
// countersign key, and a 403 or 503 delivery all refuse, and none of
// them writes a PASSED VSA.
func TestVerifyAlgorithmCutoffCountersign(t *testing.T) { //nolint:gocognit,funlen
	now := time.Now().UTC()
	cutoff := now.Add(-24 * time.Hour)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signer := cryptoutil.NewECDSASigner(key, crypto.SHA256)
	verifier, err := signer.Verifier()
	require.NoError(t, err)
	keyID, err := verifier.KeyID()
	require.NoError(t, err)
	pub, err := verifier.Bytes()
	require.NoError(t, err)

	artifact := []byte("release archive")
	sum := sha256.Sum256(artifact)
	artifactDigest := hex.EncodeToString(sum[:])
	stmt, err := json.Marshal(map[string]any{
		"_type":         intoto.StatementType,
		"subject":       []map[string]any{{"name": "app.tar.gz", "digest": map[string]string{"sha256": artifactDigest}}},
		"predicateType": attestation.CollectionType,
		"predicate": map[string]any{"name": "build", "attestations": []any{map[string]any{
			"type":        environmentType,
			"attestation": map[string]any{"os": "linux", "hostname": "builder", "username": "ci"},
		}}},
	})
	require.NoError(t, err)
	env, err := dsse.Sign(intoto.PayloadType, bytes.NewReader(stmt), dsse.SignWithSigners(signer))
	require.NoError(t, err)
	// Stored indented, so a verifier that re-marshalled the decoded envelope
	// would name other bytes than the record does.
	stored, err := json.MarshalIndent(env, "", "  ")
	require.NoError(t, err)
	compact, err := json.Marshal(env)
	require.NoError(t, err)
	gitoid := evidenceseal.GitoidOf(stored).String()

	pol := policy.Policy{
		Expires:    metav1.NewTime(now.Add(time.Hour)),
		PublicKeys: map[string]policy.PublicKey{keyID: {KeyID: keyID, Key: pub}},
		Steps: map[string]policy.Step{"build": {Name: "build",
			Functionaries: []policy.Functionary{{Type: "publickey", PublicKeyID: keyID}},
			Attestations:  []policy.Attestation{{Type: environmentType}}}},
	}
	policyBytes, err := json.Marshal(pol)
	require.NoError(t, err)
	// The policy's own signer is decided too (#25825), so a live Ed25519 key
	// signs it: this test is about the step's signer.
	_, policyKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	policySigner := cryptoutil.NewED25519Signer(policyKey)
	policyVerifier, err := policySigner.Verifier()
	require.NoError(t, err)
	policyPub, err := policyVerifier.Bytes()
	require.NoError(t, err)
	policyEnv, err := dsse.Sign(policy.PolicyPredicate, bytes.NewReader(policyBytes), dsse.SignWithSigners(policySigner))
	require.NoError(t, err)
	policyRaw, err := json.Marshal(policyEnv)
	require.NoError(t, err)

	keyDir := t.TempDir()
	csKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	cs, err := evidenceseal.NewFileSigner(writeKeyPEM(t, keyDir, "cs.pem", csKey))
	require.NoError(t, err)
	csSPKI, err := x509.MarshalPKIXPublicKey(&csKey.PublicKey)
	require.NoError(t, err)
	pin := evidenceseal.KeySHA256(csSPKI)
	otherKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	other, err := evidenceseal.NewFileSigner(writeKeyPEM(t, keyDir, "other.pem", otherKey))
	require.NoError(t, err)

	record := func(s evidenceseal.Signer, envelope []byte, createdAt time.Time) evidenceseal.Countersignature {
		rec, err := evidenceseal.Countersign(t.Context(), s, envelope, createdAt, now)
		require.NoError(t, err)
		return rec
	}
	before := cutoff.Add(-24 * time.Hour)

	for _, tc := range []struct {
		mode   string
		cutoff bool
		extra  []string // flags given as written, read as-is
		status int
		recs   []evidenceseal.Countersignature
		pins   []string
		code   int // 0: passes; -1: refused before any evidence is read
	}{
		{mode: "no-cutoff", code: 0},
		// An empty CI variable must not turn the gate off.
		{mode: "empty-cutoff", extra: []string{"--algorithm-retire-after="}, code: -1},
		{mode: "empty-pin", cutoff: true, extra: []string{"--countersign-key-sha256="}, code: -1},
		{mode: "covered", cutoff: true, status: 200, recs: []evidenceseal.Countersignature{record(cs, stored, before)}, pins: []string{pin}},
		{mode: "covered-among-bad", cutoff: true, status: 200, recs: []evidenceseal.Countersignature{record(other, stored, before), record(cs, stored, before)}, pins: []string{pin}},
		{mode: "none", cutoff: true, status: 200, pins: []string{pin}, code: ExitDenied},
		{mode: "after-cutoff", cutoff: true, status: 200, recs: []evidenceseal.Countersignature{record(cs, stored, cutoff.Add(time.Second))}, pins: []string{pin}, code: ExitDenied},
		{mode: "other-bytes", cutoff: true, status: 200, recs: []evidenceseal.Countersignature{record(cs, compact, before)}, pins: []string{pin}, code: ExitDenied},
		{mode: "unpinned", cutoff: true, status: 200, recs: []evidenceseal.Countersignature{record(other, stored, before)}, pins: []string{pin}, code: ExitDenied},
		{mode: "no-pins", cutoff: true, status: 200, recs: []evidenceseal.Countersignature{record(cs, stored, before)}, code: ExitDenied},
		{mode: "403", cutoff: true, status: 403, pins: []string{pin}, code: ExitError},
		{mode: "503", cutoff: true, status: 503, pins: []string{pin}, code: ExitError},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			sandboxVerifyEnv(t)
			dir := t.TempDir()
			write := func(name string, data []byte) string {
				p := filepath.Join(dir, name)
				require.NoError(t, os.WriteFile(p, data, 0o600))
				return p
			}
			var deliveries atomic.Int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/query":
					q, _ := io.ReadAll(r.Body)
					edges := []any{}
					if bytes.Contains(q, []byte(artifactDigest)) {
						edges = append(edges, map[string]any{"node": map[string]string{"gitoidSha256": gitoid}})
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"dsses": map[string]any{"edges": edges}}})
				case "/download/" + gitoid:
					_, _ = w.Write(stored)
				case evidenceseal.DeliveryPath + gitoid:
					deliveries.Add(1)
					if tc.status != http.StatusOK {
						w.WriteHeader(tc.status)
						return
					}
					recs := tc.recs
					if recs == nil {
						recs = []evidenceseal.Countersignature{}
					}
					_ = json.NewEncoder(w).Encode(evidenceseal.Delivery{Countersignatures: recs})
				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(srv.Close)
			vsaPath := filepath.Join(dir, "vsa.json")
			args := []string{write("app.tar.gz", artifact), "-p", write("policy.json", policyRaw), "-k", write("policy.pub", policyPub),
				"--platform-url", "", "--enable-archivista", "--archivista-server", srv.URL, "--archivista-oidc=false",
				"--no-embedded-trust", "--vsa-outfile", vsaPath}
			if tc.cutoff {
				args = append(args, "--algorithm-retire-after", "ecdsa-p256-sha256="+cutoff.Format(time.RFC3339))
			}
			for _, p := range tc.pins {
				args = append(args, "--countersign-key-sha256", p)
			}
			args = append(args, tc.extra...)
			cmd := VerifyCmd()
			cmd.SetArgs(args)
			err := cmd.ExecuteContext(t.Context())
			if tc.code == -1 {
				require.ErrorContains(t, err, strings.TrimSuffix(tc.extra[0], "="))
				require.False(t, errors.As(err, new(*VerifyExitError)), "refused as a usage error, not a verdict: %v", err)
				require.Zero(t, deliveries.Load())
				return
			}
			if tc.code == 0 {
				require.NoError(t, err)
				_, statErr := os.Stat(vsaPath)
				require.NoError(t, statErr, "a passing verify writes its VSA")
			} else {
				var exit *VerifyExitError
				require.True(t, errors.As(err, &exit), "want a VerifyExitError, got %v", err)
				require.Equal(t, tc.code, exit.Code, fmt.Sprint(err))
				if tc.code == ExitError {
					require.ErrorIs(t, err, policy.ErrAlgorithmRefused, "no verdict names the refusal it rests on")
				}
				requireNoPassedVSA(t, vsaPath, tc.code == ExitError)
			}
			if tc.cutoff && len(tc.pins) > 0 {
				require.Equal(t, int64(1), deliveries.Load(), "the records are read once per envelope")
			} else {
				require.Zero(t, deliveries.Load(), "no cutoff, or no pinned key, reads no records")
			}
		})
	}
}

// requireNoPassedVSA: a denial may record a FAILED VSA, a verify that
// reached no verdict writes none, and neither ever writes PASSED.
func requireNoPassedVSA(t *testing.T, vsaPath string, noVerdict bool) {
	t.Helper()
	vsaBytes, readErr := os.ReadFile(vsaPath)
	if noVerdict {
		require.ErrorIs(t, readErr, os.ErrNotExist, "no verdict writes no VSA")
		return
	}
	if readErr != nil {
		require.ErrorIs(t, readErr, os.ErrNotExist)
		return
	}
	var stmt intoto.Statement
	require.NoError(t, json.Unmarshal(vsaBytes, &stmt))
	var vsa slsa.VerificationSummary
	require.NoError(t, json.Unmarshal(stmt.Predicate, &vsa))
	require.NotEqual(t, slsa.PassedVerificationResult, vsa.VerificationResult, "a refused verify writes no PASSED VSA")
}
