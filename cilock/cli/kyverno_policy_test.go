// jade:ring local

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

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

type kpCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func kpIssue(t *testing.T, tpl *x509.Certificate, parent *kpCA) *kpCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	parentCert, parentKey := tpl, key
	if parent != nil {
		parentCert, parentKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parentCert, &key.PublicKey, parentKey)
	require.NoError(t, err)
	c, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &kpCA{cert: c, key: key}
}

func kpCATemplate(serial int64, cn string) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn, Organization: []string{"TestifySec"}},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, IsCA: true, BasicConstraintsValid: true,
	}
}

func kpPEM(certs ...*x509.Certificate) string {
	var b strings.Builder
	for _, c := range certs {
		b.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	return b.String()
}

// platformPKI is the hosted platform's shape: a Fulcio intermediate under a
// root, and a TSA leaf under that same root.
type platformPKI struct {
	fulcioRoot, fulcioInter, tsaRoot, tsaLeaf *kpCA
}

func newPlatformPKI(t *testing.T) platformPKI {
	t.Helper()
	fr := kpIssue(t, kpCATemplate(1, "TestifySec Platform Root"), nil)
	fi := kpIssue(t, kpCATemplate(2, "TestifySec Platform Fulcio CA"), fr)
	tr := fr // production shape: the TSA sits under the trust bundle's root (#12617)
	tl := kpIssue(t, &x509.Certificate{
		SerialNumber: big.NewInt(4), Subject: pkix.Name{CommonName: "TestifySec Platform TSA"},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}, tr)
	return platformPKI{fulcioRoot: fr, fulcioInter: fi, tsaRoot: tr, tsaLeaf: tl}
}

// platformServer serves discovery and the TSA chain on loopback http, the one
// place cilock accepts plain http for trust material.
func platformServer(t *testing.T, signing map[string]any, tsaChain string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	mux.HandleFunc("/.well-known/judge-configuration", func(w http.ResponseWriter, _ *http.Request) {
		s := map[string]any{"tsa_cert_chain_url": srv.URL + "/api/v1/timestamp/certchain"}
		for k, v := range signing {
			s[k] = v
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"signing": s})
	})
	mux.HandleFunc("/api/v1/timestamp/certchain", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(tsaChain))
	})
	return srv
}

const kpIssuer = "https://platform.example/fulcio/oidc"

func goodSigning(p platformPKI) map[string]any {
	return map[string]any{
		"fulcio_oidc_issuer": kpIssuer,
		"trust_bundle_pem":   kpPEM(p.fulcioInter.cert, p.fulcioRoot.cert),
	}
}

func TestKeylessTrustCarriesThePlatformRoot(t *testing.T) {
	pki := newPlatformPKI(t)
	srv := platformServer(t, goodSigning(pki), kpPEM(pki.tsaLeaf.cert, pki.tsaRoot.cert))

	in, err := discoverKeylessTrust(srv.URL)
	require.NoError(t, err)
	require.Equal(t, kpIssuer, in.issuer)
	require.Equal(t, "TestifySec Platform Fulcio CA", in.fulcio[0].Subject.CommonName)
	require.Equal(t, "TestifySec Platform TSA", in.tsaChain[0].Subject.CommonName)

	// The root is what Kyverno hands sigstore-go (ivpol/cosign/opts.go
	// resolveTrustedMaterial: root.NewTrustedRootFromJSON). It names the
	// platform Fulcio chain and TSA, and no log of any kind.
	tr, err := root.NewTrustedRootFromJSON(in.trustedRoot)
	require.NoError(t, err)
	cas := tr.FulcioCertificateAuthorities()
	require.Len(t, cas, 1)
	fca := cas[0].(*root.FulcioCertificateAuthority)
	require.Equal(t, pki.fulcioRoot.cert.Raw, fca.Root.Raw)
	require.Len(t, fca.Intermediates, 1)
	require.Equal(t, pki.fulcioInter.cert.Raw, fca.Intermediates[0].Raw)
	tsas := tr.TimestampingAuthorities()
	require.Len(t, tsas, 1)
	tsa := tsas[0].(*root.SigstoreTimestampingAuthority)
	require.Equal(t, pki.tsaLeaf.cert.Raw, tsa.Leaf.Raw)
	require.Equal(t, pki.tsaRoot.cert.Raw, tsa.Root.Raw)
	require.Empty(t, tr.RekorLogs())
	require.Empty(t, tr.CTLogs())

	// A ten-minute leaf from the platform intermediate chains under the root;
	// one from a same-named stranger CA does not.
	leafTpl := &x509.Certificate{
		SerialNumber: big.NewInt(9), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(9 * time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	_, err = verify.VerifyLeafCertificate(time.Now(), kpIssue(t, leafTpl, pki.fulcioInter).cert, tr)
	require.NoError(t, err)
	stranger := kpIssue(t, kpCATemplate(5, "TestifySec Platform Fulcio CA"), nil)
	_, err = verify.VerifyLeafCertificate(time.Now(), kpIssue(t, leafTpl, stranger).cert, tr)
	require.Error(t, err)
}

// Every trust refusal: a root built from partial trust material would deny
// everything for a reason nobody could see, or trust what it should not.
func TestKyvernoKeylessPolicyRefuses(t *testing.T) {
	pki := newPlatformPKI(t)
	tsaChain := kpPEM(pki.tsaLeaf.cert, pki.tsaRoot.cert)
	foreignRoot := kpIssue(t, kpCATemplate(9, "Foreign TSA Root"), nil)
	foreignLeaf := kpIssue(t, &x509.Certificate{
		SerialNumber: big.NewInt(10), Subject: pkix.Name{CommonName: "Foreign TSA"},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}, foreignRoot)
	foreignTSAChain := kpPEM(foreignLeaf.cert, foreignRoot.cert)
	orphan := kpIssue(t, kpCATemplate(6, "Orphan CA"), kpIssue(t, kpCATemplate(7, "Absent Root"), nil))

	for name, tc := range map[string]struct {
		signing  map[string]any
		tsaChain string
		want     string
	}{
		"no trust bundle":       {map[string]any{"fulcio_oidc_issuer": kpIssuer}, tsaChain, "trust_bundle_pem"},
		"an empty trust bundle": {map[string]any{"fulcio_oidc_issuer": kpIssuer, "trust_bundle_pem": ""}, tsaChain, "trust_bundle_pem"},
		"a blank trust bundle":  {map[string]any{"fulcio_oidc_issuer": kpIssuer, "trust_bundle_pem": " \n"}, tsaChain, "trust_bundle_pem"},
		"an intermediate whose root is not in the bundle": {map[string]any{
			"fulcio_oidc_issuer": kpIssuer, "trust_bundle_pem": kpPEM(pki.fulcioInter.cert, pki.fulcioRoot.cert, orphan.cert),
		}, tsaChain, "Orphan CA"},
		"a TSA chain with no leaf":   {goodSigning(pki), kpPEM(pki.tsaRoot.cert), "TSA"},
		"a TSA chain with no root":   {goodSigning(pki), kpPEM(pki.tsaLeaf.cert), "TSA"},
		"a TSA leaf from another CA": {goodSigning(pki), kpPEM(pki.tsaLeaf.cert, kpIssue(t, kpCATemplate(8, "Other TSA Root"), nil).cert), "TSA"},

		// A well-formed chain under a root the Fulcio bundle does not hold:
		// the trust must refuse it as unanchored, not trust it (#12617).
		"a complete TSA chain under a foreign root": {goodSigning(pki), foreignTSAChain, "not anchored"},
	} {
		t.Run(name, func(t *testing.T) {
			srv := platformServer(t, tc.signing, tc.tsaChain)
			_, err := discoverKeylessTrust(srv.URL)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

type renderedPolicy struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name      string `yaml:"name"`
		Namespace string `yaml:"namespace"`
	} `yaml:"metadata"`
	Spec struct {
		ValidationActions []string `yaml:"validationActions"`
		MatchConstraints  struct {
			ResourceRules []struct {
				APIGroups  []string `yaml:"apiGroups"`
				Operations []string `yaml:"operations"`
				Resources  []string `yaml:"resources"`
			} `yaml:"resourceRules"`
		} `yaml:"matchConstraints"`
		MatchImageReferences []map[string]string `yaml:"matchImageReferences"`
		Validation           map[string]bool     `yaml:"validationConfigurations"`
		Attestors            []struct {
			Name   string `yaml:"name"`
			Cosign struct {
				Keyless struct {
					Identities []map[string]string `yaml:"identities"`
				} `yaml:"keyless"`
				CTLog       map[string]bool   `yaml:"ctlog"`
				TrustedRoot map[string]string `yaml:"trustedRoot"`
			} `yaml:"cosign"`
		} `yaml:"attestors"`
		Attestations []struct {
			Name   string            `yaml:"name"`
			Intoto map[string]string `yaml:"intoto"`
		} `yaml:"attestations"`
		Validations []map[string]string `yaml:"validations"`
	} `yaml:"spec"`
}

// renderKeyless pins kpPolicyDigest unless the caller sets --policy-digest or
// --action: Deny refuses to render without a pin.
func renderKeyless(t *testing.T, args ...string) (renderedPolicy, string) {
	t.Helper()
	if !contains(args, "--policy-digest") && !contains(args, "--action") {
		args = append(args, "--policy-digest", kpPolicyDigest)
	}
	stdout, _, err := executeCmdOutput(append([]string{"kyverno", "policy", "--keyless"}, args...)...)
	require.NoError(t, err)
	var p renderedPolicy
	require.NoError(t, yaml.Unmarshal([]byte(stdout), &p))
	return p, stdout
}

func TestKyvernoKeylessPolicyCarriesThePlatformRootInline(t *testing.T) {
	pki := newPlatformPKI(t)
	srv := platformServer(t, goodSigning(pki), kpPEM(pki.tsaLeaf.cert, pki.tsaRoot.cert))

	p, _ := renderKeyless(t, "--platform-url", srv.URL, "--image", "registry.example.com/acme/*")
	require.Equal(t, "policies.kyverno.io/v1", p.APIVersion)
	require.Equal(t, "ImageValidatingPolicy", p.Kind)
	require.Empty(t, p.Metadata.Namespace)
	require.Equal(t, []string{"Deny"}, p.Spec.ValidationActions)
	require.Equal(t, []map[string]string{{"glob": "registry.example.com/acme/*"}}, p.Spec.MatchImageReferences)
	require.Equal(t, map[string]bool{"mutateDigest": true, "verifyDigest": true, "required": true}, p.Spec.Validation)

	require.Len(t, p.Spec.Attestors, 1)
	a := p.Spec.Attestors[0].Cosign
	require.Equal(t, []map[string]string{{"issuer": kpIssuer, "subject": "judge-internal@testifysec.com"}}, a.Keyless.Identities)
	require.Equal(t, map[string]bool{"insecureIgnoreTlog": true, "insecureIgnoreSCT": true}, a.CTLog)
	require.Len(t, p.Spec.Attestations, 1)
	require.Equal(t, "https://aflock.ai/attestation-collection/v0.1", p.Spec.Attestations[0].Intoto["type"])

	// The inline root is the one discovery built, byte for byte
	// (TestKeylessTrustCarriesThePlatformRoot covers what it holds).
	in, err := discoverKeylessTrust(srv.URL)
	require.NoError(t, err)
	require.JSONEq(t, string(in.trustedRoot), a.TrustedRoot["value"])
	tr, err := root.NewTrustedRootFromJSON([]byte(a.TrustedRoot["value"]))
	require.NoError(t, err)
	require.Len(t, tr.FulcioCertificateAuthorities(), 1)
	require.Len(t, tr.TimestampingAuthorities(), 1)
	require.Empty(t, tr.RekorLogs())
	require.Empty(t, tr.CTLogs())

	// The verdict is read from the VSA inside the collection, and the VSA
	// must be about this image.
	exprs := make([]string, 0, len(p.Spec.Validations))
	for _, v := range p.Spec.Validations {
		exprs = append(exprs, v["expression"])
	}
	all := strings.Join(exprs, "\n")
	require.Contains(t, all, "verifyAttestationSignatures(image, attestations.vsa, [attestors.platform]) > 0")
	require.Contains(t, all, "a.type == 'https://slsa.dev/verification_summary/v1' && a.attestation.verificationResult == 'PASSED'")
	require.Contains(t, all, "image.split('@')[1]")
}

// Every way a pod gets an image past admission is covered: each match target
// that carries a pod spec (a pod, and the ephemeralcontainers subresource
// kubectl debug writes to), and each container kind Kyverno's images context
// extracts from a pod (kyverno pkg/cel/compiler/images.go podImageExtractors).
// A kind a validation does not iterate is an image the policy never checks.
func TestKyvernoKeylessPolicyCoversEveryContainerKindAndTarget(t *testing.T) {
	pki := newPlatformPKI(t)
	srv := platformServer(t, goodSigning(pki), kpPEM(pki.tsaLeaf.cert, pki.tsaRoot.cert))
	p, _ := renderKeyless(t, "--platform-url", srv.URL, "--image", "r/*")

	for _, target := range []string{"pods", "pods/ephemeralcontainers"} {
		t.Run("matches "+target, func(t *testing.T) {
			matched := false
			for _, r := range p.Spec.MatchConstraints.ResourceRules {
				if contains(r.Resources, target) && contains(r.APIGroups, "") &&
					contains(r.Operations, "CREATE") && contains(r.Operations, "UPDATE") {
					matched = true
				}
			}
			require.True(t, matched, "no CREATE+UPDATE rule in the core group matches %q", target)
		})
	}

	require.Len(t, p.Spec.Validations, 3)
	for _, v := range p.Spec.Validations {
		expr := v["expression"]
		// Each validation quantifies over its image set with .all(image, ...);
		// the set is everything before that call.
		set, _, ok := strings.Cut(expr, ".all(image,")
		require.True(t, ok, "validation does not quantify over images: %s", expr)
		for _, kind := range []string{"containers", "initContainers", "ephemeralContainers"} {
			t.Run(v["message"]+"/"+kind, func(t *testing.T) {
				require.Contains(t, set, "images."+kind, "this validation never checks %s", kind)
			})
		}
	}
}

func TestKyvernoKeylessPolicyNamespacedAndOverrides(t *testing.T) {
	pki := newPlatformPKI(t)
	srv := platformServer(t, goodSigning(pki), kpPEM(pki.tsaLeaf.cert, pki.tsaRoot.cert))
	p, _ := renderKeyless(t, "--platform-url", srv.URL, "--image", "a/*", "--image", "b/*",
		"--namespace", "kyverno-dogfood", "--name", "keyless-vsa", "--subject", "ci@example.com", "--action", "Audit")
	require.Equal(t, "NamespacedImageValidatingPolicy", p.Kind)
	require.Equal(t, "kyverno-dogfood", p.Metadata.Namespace)
	require.Equal(t, "keyless-vsa", p.Metadata.Name)
	require.Equal(t, []string{"Audit"}, p.Spec.ValidationActions)
	require.Equal(t, []map[string]string{{"glob": "a/*"}, {"glob": "b/*"}}, p.Spec.MatchImageReferences)
	require.Equal(t, "ci@example.com", p.Spec.Attestors[0].Cosign.Keyless.Identities[0]["subject"])
}

// Every command-level refusal; the trust refusals are in
// TestKyvernoKeylessPolicyRefuses.
func TestKyvernoKeylessPolicyRefusesFlags(t *testing.T) {
	pki := newPlatformPKI(t)
	tsaChain := kpPEM(pki.tsaLeaf.cert, pki.tsaRoot.cert)
	for name, tc := range map[string]struct {
		signing map[string]any
		args    []string
		want    string
	}{
		"no --keyless":   {goodSigning(pki), []string{"--no-keyless"}, "--keyless"},
		"no --image":     {goodSigning(pki), []string{"--no-image"}, "--image"},
		"no issuer":      {map[string]any{"trust_bundle_pem": kpPEM(pki.fulcioInter.cert, pki.fulcioRoot.cert)}, nil, "fulcio_oidc_issuer"},
		"a bad --action": {goodSigning(pki), []string{"--action", "Warn"}, "--action"},
	} {
		t.Run(name, func(t *testing.T) {
			srv := platformServer(t, tc.signing, tsaChain)
			args := []string{"kyverno", "policy"}
			if !contains(tc.args, "--no-keyless") {
				args = append(args, "--keyless")
			}
			args = append(args, "--platform-url", srv.URL, "--policy-digest", kpPolicyDigest)
			if !contains(tc.args, "--no-image") {
				args = append(args, "--image", "r/*")
			}
			for _, a := range tc.args {
				if !strings.HasPrefix(a, "--no-") {
					args = append(args, a)
				}
			}
			require.ErrorContains(t, executeCmd(args...), tc.want)
		})
	}
}

// The policy matches pods/ephemeralcontainers, which Kyverno's default RBAC
// (chart 1.19.2) does not let its admission and reports controllers read, so
// the policy alone stays ready=false ("missing permissions"). The output
// carries, after the policy, a ClusterRole that Kyverno's own aggregation
// labels fold into both controllers' roles: one kubectl apply makes it ready.
func TestKyvernoKeylessPolicyShipsTheEphemeralContainersRBAC(t *testing.T) {
	pki := newPlatformPKI(t)
	srv := platformServer(t, goodSigning(pki), kpPEM(pki.tsaLeaf.cert, pki.tsaRoot.cert))
	_, stdout := renderKeyless(t, "--platform-url", srv.URL, "--image", "r/*")

	type clusterRole struct {
		APIVersion string `yaml:"apiVersion"`
		Kind       string `yaml:"kind"`
		Metadata   struct {
			Name   string            `yaml:"name"`
			Labels map[string]string `yaml:"labels"`
		} `yaml:"metadata"`
		Rules []struct {
			APIGroups []string `yaml:"apiGroups"`
			Resources []string `yaml:"resources"`
			Verbs     []string `yaml:"verbs"`
		} `yaml:"rules"`
	}
	dec := yaml.NewDecoder(strings.NewReader(stdout))
	var kinds []string
	var role *clusterRole
	for {
		var doc clusterRole
		if err := dec.Decode(&doc); err != nil {
			require.ErrorIs(t, err, io.EOF)
			break
		}
		kinds = append(kinds, doc.Kind)
		if doc.Kind == "ClusterRole" {
			d := doc
			role = &d
		}
	}
	// The policy stays the first document: a reader that takes one document
	// gets the policy, as before.
	require.Equal(t, []string{"ImageValidatingPolicy", "ClusterRole"}, kinds)
	require.NotNil(t, role)
	require.Equal(t, "rbac.authorization.k8s.io/v1", role.APIVersion)
	require.Equal(t, "true", role.Metadata.Labels["rbac.kyverno.io/aggregate-to-admission-controller"])
	require.Equal(t, "true", role.Metadata.Labels["rbac.kyverno.io/aggregate-to-reports-controller"])
	require.Len(t, role.Rules, 1)
	require.Equal(t, []string{""}, role.Rules[0].APIGroups)
	require.Equal(t, []string{"pods/ephemeralcontainers"}, role.Rules[0].Resources)
	require.ElementsMatch(t, []string{"get", "list", "watch"}, role.Rules[0].Verbs)
	require.Equal(t, "kyverno:cilock:cluster:judge-keyless-vsa:ephemeralcontainers", role.Metadata.Name)

	// The role is cluster-scoped, so its name carries the policy's scope:
	// same-named policies in two namespaces (or one cluster-wide) get roles
	// of their own, and kubectl delete -f on one manifest leaves the others'.
	roleName := func(args ...string) string {
		_, out := renderKeyless(t, append([]string{"--platform-url", srv.URL, "--image", "r/*", "--name", "verify"}, args...)...)
		dec := yaml.NewDecoder(strings.NewReader(out))
		for {
			var doc clusterRole
			require.NoError(t, dec.Decode(&doc))
			if doc.Kind == "ClusterRole" {
				return doc.Metadata.Name
			}
		}
	}
	names := []string{roleName(), roleName("--namespace", "team-a"), roleName("--namespace", "team-b")}
	require.Equal(t, []string{
		"kyverno:cilock:cluster:verify:ephemeralcontainers",
		"kyverno:cilock:ns:team-a:verify:ephemeralcontainers",
		"kyverno:cilock:ns:team-b:verify:ephemeralcontainers",
	}, names)
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}
