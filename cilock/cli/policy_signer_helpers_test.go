// jade:ring local

package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/aflock-ai/rookery/cilock/internal/embeddedtrust"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/sigstore/fulcio/pkg/certificate"
	"github.com/stretchr/testify/require"
)

// Helpers for testing a release's baked policy signer (a committed signer
// document compiled into cilock's embedded trust) against the identity that
// signs the release's policy. They drive runVerify through the embedded-trust
// seam, so the path under test is the shipped one: embedded trust ->
// applyEmbedded -> verify.go's policy-signer options -> policysig.
//
// Background: testifysec/judge's v4.6.1 appliance baked a signer with
// commonname "" and uris ["*"] and refused its own release signature (run
// 37671967734). A Fulcio GitHub Actions cert has an empty CommonName, and
// policysig relaxes an empty CN constraint only when a URI or email list pins
// identity concretely (attestation/policysig/policysig.go
// effectivePolicySignerCommonName).

// releaseIdentity is the Fulcio identity GitHub Actions gets for a workflow
// run: the SAN URI is the workflow at the ref, and the extensions carry the
// same facts. Each field mirrors the v4.6.1 signing certificate.
type releaseIdentity struct {
	repo     string // https://github.com/<owner>/<repo>
	repoID   string // GitHub's immutable repository id; Fulcio renders it as SourceRepositoryIdentifier
	workflow string // path under the repo, e.g. .github/workflows/cd.yml
	ref      string // refs/tags/v4.6.1
	issuer   string
}

func (id releaseIdentity) workflowURI() string {
	return id.repo + "/" + id.workflow + "@" + id.ref
}

// readPolicySigner loads a committed signer document the way the release
// bakes it: the comment key dropped, the roots added under the names the
// document itself uses. Its policy_signers and policy_timestamp_roots go into
// the Trust verbatim; the decoder refuses unknown keys exactly as
// embeddedtrust.parse does.
func readPolicySigner(t *testing.T, path string, fulcioPEM, tsaPEM []byte) *embeddedtrust.Trust {
	t.Helper()
	body, err := os.ReadFile(path) //nolint:gosec // a committed fixture path
	require.NoError(t, err)
	var doc map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(body, &doc))
	delete(doc, "_comment")
	var names struct {
		Signers []struct {
			CertConstraint struct {
				Roots []string `json:"roots"`
			} `json:"certConstraint"`
		} `json:"policy_signers"`
		TSA []string `json:"policy_timestamp_roots"`
	}
	require.NoError(t, json.Unmarshal(body, &names))
	require.Len(t, names.Signers, 1)
	require.Len(t, names.Signers[0].CertConstraint.Roots, 1)
	require.Len(t, names.TSA, 1)
	roots, err := json.Marshal([]embeddedtrust.Root{
		{Name: names.Signers[0].CertConstraint.Roots[0], Kind: embeddedtrust.KindFulcioRoot, PEM: string(fulcioPEM)},
		{Name: names.TSA[0], Kind: embeddedtrust.KindTSARoot, PEM: string(tsaPEM)},
	})
	require.NoError(t, err)
	doc["roots"] = roots
	body, err = json.Marshal(doc)
	require.NoError(t, err)
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var trust embeddedtrust.Trust
	require.NoError(t, dec.Decode(&trust))
	require.Len(t, trust.PolicySigners, 1)
	return &trust
}

// releaseLeaf issues a keyless leaf the way Fulcio does for a GitHub Actions
// token: empty subject, the workflow URI as the only SAN, the OIDC claims as
// 1.3.6.1.4.1.57264.1.* extensions.
func releaseLeaf(t *testing.T, id releaseIdentity, root *x509.Certificate, rootKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	exts, err := certificate.Extensions{
		Issuer:                              id.issuer,
		GithubWorkflowTrigger:               "push",
		GithubWorkflowRef:                   id.ref,
		BuildSignerURI:                      id.workflowURI(),
		RunnerEnvironment:                   "self-hosted",
		SourceRepositoryURI:                 id.repo,
		SourceRepositoryIdentifier:          id.repoID,
		SourceRepositoryRef:                 id.ref,
		BuildConfigURI:                      id.workflowURI(),
		BuildTrigger:                        "push",
		RunInvocationURI:                    id.repo + "/actions/runs/37671967734/attempts/1",
		SourceRepositoryVisibilityAtSigning: "private",
	}.Render()
	require.NoError(t, err)
	san, err := url.Parse(id.workflowURI())
	require.NoError(t, err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)
	tpl := &x509.Certificate{
		SerialNumber:    serial,
		Subject:         pkix.Name{},
		NotBefore:       time.Now().Add(-time.Minute),
		NotAfter:        time.Now().Add(10 * time.Minute),
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		URIs:            []*url.URL{san},
		ExtraExtensions: exts,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, root, &key.PublicKey, rootKey)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	require.Empty(t, leaf.Subject.CommonName, "a Fulcio GitHub Actions leaf carries no CommonName")
	return leaf, key
}

// verifyAsShippedCilock signs a policy as id and runs `cilock verify` the way
// seed-appliance-bundle does: --policy, --attestations, --platform-url ”,
// archivista off, no --policy-* flag, so the embedded signer applies.
func verifyAsShippedCilock(t *testing.T, signerFile string, id releaseIdentity) error {
	t.Helper()
	sandboxVerifyEnv(t)
	root, rootKey, rootPEM := trustTestCert(t, "sigstore-intermediate", nil, nil)
	tsa := newTestTSA(t, time.Now(), nil, nil)
	srv := httptest.NewServer(tsa.handler(t, time.Time{}))
	t.Cleanup(srv.Close)
	trust := readPolicySigner(t, signerFile, rootPEM, certPEM(t, tsa.Root))
	swapEmbeddedTrustLoader(t, func() (*embeddedtrust.Trust, error) { return trust, nil })

	leaf, leafKey := releaseLeaf(t, id, root, rootKey)
	signer, err := cryptoutil.NewSigner(leafKey,
		cryptoutil.SignWithCertificate(leaf),
		cryptoutil.SignWithRoots([]*x509.Certificate{root}),
	)
	require.NoError(t, err)

	dir := t.TempDir()
	sign := func(name, payloadType string, payload []byte) string {
		env, err := dsse.Sign(payloadType, bytes.NewReader(payload), dsse.SignWithSigners(signer),
			dsse.SignWithTimestampers(timestamp.NewTimestamper(timestamp.TimestampWithUrl(srv.URL))))
		require.NoError(t, err)
		body, err := json.Marshal(env)
		require.NoError(t, err)
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, body, 0o600))
		return p
	}
	policyBody := []byte(`{"expires":"` + time.Now().Add(time.Hour).UTC().Format(time.RFC3339) +
		`","steps":{"appliance-build":{"name":"appliance-build","functionaries":[{"type":"root","certConstraint":{"commonname":"*","dnsnames":["*"],"emails":["*"],"organizations":["*"],"uris":["*"],"roots":["*"]}}],"attestations":[]}}}`)
	policyPath := sign("policy.json.signed", "https://witness.testifysec.com/policy/v0.1", policyBody)
	attPath := sign("build.attestation.json", "application/vnd.in-toto+json", []byte(`{"_type":"https://in-toto.io/Statement/v0.1","subject":[],"predicateType":"https://witness.dev/attestation-collection/v0.1","predicate":{"name":"appliance-build","attestations":[]}}`))
	artifact := filepath.Join(dir, "judge-api.tar.gz")
	require.NoError(t, os.WriteFile(artifact, []byte("archive"), 0o600))

	return runVerify(context.Background(), options.VerifyOptions{
		PolicyFilePath:       policyPath,
		AttestationFilePaths: []string{attPath},
		ArtifactFilePath:     artifact,
	}, nil, nil, false)
}

// signerIdentityRefused reports whether verify refused the policy signer's
// identity: the signature chained and was timestamped, and the cert matched no
// configured signer. That is the v4.6.1 error, and the only refusal the
// identity cases below may produce.
func signerIdentityRefused(err error) bool {
	return err != nil && strings.Contains(err.Error(), "failed to verify policy signature") &&
		strings.Contains(err.Error(), "signer identity matched no configured policy verifier")
}
