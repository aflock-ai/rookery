// jade:ring nightly

//go:build sigstore_verify

// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cli

// #13117 point 4, without production: the platform's keyless VSA, attached
// with `cilock attach --trust-bundle`, run through the policy
// `cilock kyverno policy --keyless` renders, by the real Kyverno CLI
// (`kyverno apply --registry`), after the VSA's ten-minute Fulcio leaf has
// expired. kyverno_policy_pin_test.go models Kyverno; this runs it.
//
// The red case is the TSA certificate production serves today: the
// timeStamping EKU set non-critical (judge-api pkg/pki derive.go before
// #13589). sigstore-go refuses every token under it, so nothing admits until
// PKI_TSA_REISSUE_CRITICAL_EKU is set (docs/design/planned/platform-tsa-critical-eku.md §5).
//
// It needs a Kyverno CLI, $KYVERNO_BIN (kaKyvernoCLI).

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/egressguard"
	dtimestamp "github.com/digitorus/timestamp"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/stretchr/testify/require"
)

const kaKyvernoVersion = "1.19.1" // Adobe's version, and the edge suite's pin

var oidFulcioIssuerV2 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}

// kaTSA stamps every token at one time, under a leaf whose timeStamping EKU
// is critical or not.
type kaTSA struct {
	leaf *x509.Certificate
	key  *ecdsa.PrivateKey
	at   time.Time
}

func newKaTSA(t *testing.T, root *kpCA, criticalEKU bool, at time.Time) *kaTSA {
	t.Helper()
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(4), Subject: pkix.Name{CommonName: "TestifySec Platform TSA"},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if criticalEKU {
		eku, err := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})
		require.NoError(t, err)
		tpl.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Critical: true, Value: eku}}
	} else {
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping} // Go writes it non-critical
	}
	leaf := kpIssue(t, tpl, root)
	return &kaTSA{leaf: leaf.cert, key: leaf.key, at: at}
}

func (a *kaTSA) Timestamp(_ context.Context, r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(b)
	resp, err := (&dtimestamp.Timestamp{
		HashAlgorithm: crypto.SHA256, HashedMessage: h[:], Time: a.at,
		Policy: asn1.ObjectIdentifier{1, 2, 3, 4, 1}, AddTSACertificate: true,
	}).CreateResponseWithOpts(a.leaf, a.key, crypto.SHA256)
	if err != nil {
		return nil, err
	}
	parsed, err := dtimestamp.ParseResponse(resp)
	if err != nil {
		return nil, err
	}
	return parsed.RawToken, nil
}

// kaPlatformVSA signs the platform's VSA the way platformsign does: a
// collection holding one SLSA VSA about the image, signed by a ten-minute
// Fulcio leaf for judge-internal@testifysec.com under the platform's Fulcio
// CA, whose chain rides as intermediates, with one RFC 3161 token.
func kaPlatformVSA(t *testing.T, pki platformPKI, tsa *kaTSA, notBefore time.Time, imageHex, result string) dsse.Envelope {
	t.Helper()
	issuerExt, err := asn1.MarshalWithParams(kpIssuer, "utf8")
	require.NoError(t, err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: notBefore, NotAfter: notBefore.Add(10 * time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		EmailAddresses:  []string{platformSignerSubject},
		ExtraExtensions: []pkix.Extension{{Id: oidFulcioIssuerV2, Value: issuerExt}},
	}, pki.fulcioInter.cert, &key.PublicKey, pki.fulcioInter.key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	base, err := cryptoutil.NewSigner(key)
	require.NoError(t, err)
	signer, err := cryptoutil.NewX509Signer(base, leaf, []*x509.Certificate{pki.fulcioInter.cert, pki.fulcioRoot.cert}, nil)
	require.NoError(t, err)
	vsa := kpVSA(result, kpPolicyDigest)
	vsa["attestation"].(map[string]any)["timeVerified"] = notBefore.UTC().Format(time.RFC3339)
	stmt, err := json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v0.1",
		"subject":       []any{map[string]any{"name": "image", "digest": map[string]string{"sha256": imageHex}}},
		"predicateType": collectionPredicateType,
		"predicate":     map[string]any{"name": "policyverify", "attestations": []any{vsa}},
	})
	require.NoError(t, err)
	env, err := dsse.Sign("application/vnd.in-toto+json", bytes.NewReader(stmt),
		dsse.SignWithSigners(signer), dsse.SignWithTimestampers(tsa))
	require.NoError(t, err)
	require.Len(t, env.Signatures, 1)
	require.Len(t, env.Signatures[0].Timestamps, 1)
	return env
}

type kaCase struct {
	criticalEKU bool   // the TSA certificate's shape
	result      string // the VSA's verificationResult
	otherFulcio bool   // signed under a Fulcio CA the policy does not trust
	noTimestamp bool   // the RFC 3161 token removed before attach
	admit       bool
	why         *regexp.Regexp // what Kyverno says on a deny; nil when admitted
}

func TestKyvernoAdmitsThePlatformKeylessVSAAfterItsLeafExpired(t *testing.T) {
	kyverno := kaKyvernoCLI(t)
	pki := newPlatformPKI(t)
	signedAt := time.Now().Add(-30 * time.Minute) // the leaf expired 20 minutes ago

	cases := map[string]kaCase{
		"PASSED, TSA EKU critical": {criticalEKU: true, result: "PASSED", admit: true},
		// What production serves today (2026-11-05: certchain shows the EKU
		// without "critical").
		// Kyverno's message does not carry sigstore-go's reason ("certificate
		// must set EKU to critical", ocibundle's TestSigstoreGoAcceptsOnlyACriticalTSAEKU).
		"PASSED, TSA EKU not critical": {result: "PASSED", why: regexp.MustCompile(`image has no VSA signed by the platform`)},
		"FAILED, TSA EKU critical":     {criticalEKU: true, result: "FAILED", why: regexp.MustCompile(`not PASSED`)},
		"PASSED, another Fulcio":       {criticalEKU: true, result: "PASSED", otherFulcio: true, why: regexp.MustCompile(`no VSA signed by the platform`)},
		"PASSED, timestamp removed":    {criticalEKU: true, result: "PASSED", noTimestamp: true, why: regexp.MustCompile(`no VSA signed by the platform`)},
	}
	for label, c := range cases {
		t.Run(label, func(t *testing.T) {
			tsa := newKaTSA(t, pki.tsaRoot, c.criticalEKU, signedAt.Add(time.Minute))
			srv := platformServer(t, goodSigning(pki), kpPEM(tsa.leaf, pki.tsaRoot.cert))

			ref, imageHex, repo := kaPushImage(t)
			signer := pki
			if c.otherFulcio {
				signer = newPlatformPKI(t)
			}
			env := kaPlatformVSA(t, signer, tsa, signedAt, imageHex, c.result)
			if c.noTimestamp {
				env.Signatures[0].Timestamps = nil
			}
			dir := t.TempDir()
			raw, err := json.Marshal(env)
			require.NoError(t, err)
			envPath := filepath.Join(dir, "vsa.json")
			require.NoError(t, os.WriteFile(envPath, raw, 0o600))
			bundlePath := filepath.Join(dir, "trust-bundle.pem")
			require.NoError(t, os.WriteFile(bundlePath, []byte(kpPEM(signer.fulcioInter.cert, signer.fulcioRoot.cert)), 0o600))
			_, _, err = executeCmdOutput("attach", ref, "--envelope", envPath, "--trust-bundle", bundlePath)
			require.NoError(t, err)

			_, policy := renderKeyless(t, "--platform-url", srv.URL, "--image", repo+"/*", "--policy-digest", kpPolicyDigest)
			require.NoError(t, os.WriteFile(filepath.Join(dir, "policy.yaml"), []byte(policy), 0o600))
			pod := fmt.Sprintf("apiVersion: v1\nkind: Pod\nmetadata: {name: app, namespace: payments}\n"+
				"spec:\n  containers: [{name: app, image: %q}]\n", ref)
			require.NoError(t, os.WriteFile(filepath.Join(dir, "pod.yaml"), []byte(pod), 0o600))

			out := kaApply(t, kyverno, dir)
			require.Regexp(t, `Applying \d+ policy rule\(s\) to 1 resource\(s\)`, out)
			if c.admit {
				require.Regexp(t, `fail: 0, warn: 0, error: 0`, out, out)
				require.NotRegexp(t, `pass: 0,`, out, out)
				return
			}
			require.NotRegexp(t, `fail: 0, warn: 0, error: 0`, out, out)
			require.Regexp(t, c.why, out, out)
		})
	}
}

// kaPushImage starts an in-process registry with the referrers API and
// returns one random image's digest reference, its hex, and its repository.
func kaPushImage(t *testing.T) (ref, imageHex, repo string) {
	t.Helper()
	t.Setenv("DOCKER_CONFIG", t.TempDir()) // anonymous: no host credentials, here or in the Kyverno CLI
	srv := httptest.NewServer(registry.New(registry.WithReferrersSupport(true), registry.Logger(log.New(io.Discard, "", 0))))
	t.Cleanup(srv.Close)
	img, err := random.Image(256, 1)
	require.NoError(t, err)
	tag, err := name.NewTag(strings.TrimPrefix(srv.URL, "http://") + "/acme/app:1")
	require.NoError(t, err)
	require.NoError(t, remote.Write(tag, img))
	h, err := img.Digest()
	require.NoError(t, err)
	return tag.Context().Digest(h.String()).String(), h.Hex, tag.Context().RegistryStr() + "/acme"
}

func kaApply(t *testing.T, kyverno, dir string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, kyverno, "apply", "policy.yaml", "--resource", "pod.yaml", "--registry", "--detailed-results") //nolint:gosec // the verified CLI, fixed arguments
	cmd.Dir = dir
	// Kyverno initializes its public-good TUF client for a keyless attestor
	// before it reads the policy's inline root (kyverno-keyless-platform-vsa.md
	// §2). Behind the egress guard that fetch is refused and Kyverno denies
	// every case, the admit included (measured with 1.19.1), so the CLI alone
	// takes the unguarded environment. The trust it verifies with is still the
	// inline root; this test and every other child stay guarded.
	cmd.Env = append(egressguard.SetupEnv(), "NO_COLOR=1")
	out, _ := cmd.CombinedOutput() // a deny exits non-zero; the summary is what is checked
	t.Logf("kyverno apply:\n%s", out)
	return string(out)
}

// kaKyvernoCLI is $KYVERNO_BIN. This package's tests stay off the network
// (egressguard, #12318), so it never fetches one: without it the test skips,
// and under KYVERNO_REQUIRED=1 it fails.
func kaKyvernoCLI(t *testing.T) string {
	t.Helper()
	p := os.Getenv("KYVERNO_BIN")
	if p == "" {
		if os.Getenv("KYVERNO_REQUIRED") == "1" {
			t.Fatalf("KYVERNO_REQUIRED=1 and KYVERNO_BIN is not set; name a kyverno %s CLI", kaKyvernoVersion)
		}
		t.Skipf("set KYVERNO_BIN to a kyverno %s CLI to run the platform keyless VSA through Kyverno", kaKyvernoVersion)
	}
	out, err := exec.Command(p, "version").CombinedOutput() //nolint:gosec // the CLI the caller named
	require.NoError(t, err, "%s version: %s", p, out)
	require.Contains(t, string(out), "Version: "+kaKyvernoVersion, "KYVERNO_BIN is not kyverno %s", kaKyvernoVersion)
	return p
}
