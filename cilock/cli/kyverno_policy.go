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
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/aflock-ai/rookery/cilock/internal/config"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	prototrustroot "github.com/sigstore/protobuf-specs/gen/pb-go/trustroot/v1"
	"github.com/spf13/cobra"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"
	"gopkg.in/yaml.v3"
)

// The trust half of cilock kyverno policy --keyless
// (docs/design/planned/kyverno-keyless-platform-vsa.md §2): the platform's
// Fulcio and TSA chains, read from its discovery document and assembled into
// the sigstore trusted root the rendered policy carries inline.

type keylessTrust struct {
	issuer      string
	fulcio      []*x509.Certificate
	tsaChain    []*x509.Certificate
	trustedRoot []byte
}

// discoverKeylessTrust reads the platform's Fulcio and TSA chains from its
// discovery document and builds the inline trusted root from them.
func discoverKeylessTrust(platformURL string) (keylessTrust, error) {
	d, err := config.Discover(platformURL)
	if err != nil {
		return keylessTrust{}, err
	}
	if d.Signing == nil || strings.TrimSpace(d.Signing.TrustBundlePEM) == "" {
		return keylessTrust{}, errors.New("discovery names no signing.trust_bundle_pem: the platform publishes no Fulcio chain to trust")
	}
	tsaPEM, err := config.FetchTSACertChain(platformURL, d, []byte(d.Signing.TrustBundlePEM))
	if err != nil {
		return keylessTrust{}, err
	}
	if len(tsaPEM) == 0 {
		return keylessTrust{}, errors.New("discovery names no signing.tsa_cert_chain_url: without the TSA, Kyverno cannot verify an expired keyless certificate")
	}
	fulcio, err := parseCertsPEM([]byte(d.Signing.TrustBundlePEM))
	if err != nil {
		return keylessTrust{}, fmt.Errorf("signing.trust_bundle_pem: %w", err)
	}
	tsa, err := parseCertsPEM(tsaPEM)
	if err != nil {
		return keylessTrust{}, fmt.Errorf("TSA chain: %w", err)
	}
	tr, err := keylessTrustedRoot(fulcio, tsa)
	if err != nil {
		return keylessTrust{}, err
	}
	return keylessTrust{issuer: d.Signing.FulcioOIDCIssuer, fulcio: fulcio, tsaChain: tsa, trustedRoot: tr}, nil
}

// parseCertsPEM reads every CERTIFICATE block and refuses any other block,
// anything that does not parse, and an empty input.
func parseCertsPEM(p []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := p
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("a %q block is not a certificate", b.Type)
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("holds no PEM certificate")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("holds data that is not a PEM certificate after the last certificate")
	}
	return out, nil
}

func selfSigned(c *x509.Certificate) bool {
	return c.IsCA && bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignatureFrom(c) == nil
}

// chainUnder orders the certificates from leaf-most to the one root signs,
// requiring that every one of them chains to that root through the others.
// A certificate outside the chain is an error: a trust bundle the policy
// would silently not use is a bundle somebody misread.
func chainUnder(rootCert *x509.Certificate, certs []*x509.Certificate) ([]*x509.Certificate, error) {
	var chain []*x509.Certificate
	parent := rootCert
	left := append([]*x509.Certificate(nil), certs...)
	for len(left) > 0 {
		next := -1
		for i, c := range left {
			if bytes.Equal(c.RawIssuer, parent.RawSubject) && c.CheckSignatureFrom(parent) == nil {
				next = i
				break
			}
		}
		if next < 0 {
			return nil, fmt.Errorf("%q does not chain to %q", left[0].Subject.String(), rootCert.Subject.String())
		}
		chain = append([]*x509.Certificate{left[next]}, chain...)
		parent = left[next]
		left = append(left[:next], left[next+1:]...)
	}
	return chain, nil
}

// keylessTrustedRoot builds the sigstore trusted root Kyverno's
// ImageValidatingPolicy takes as attestors[].cosign.trustedRoot: one Fulcio
// CA (exactly one self-signed root, every other certificate chaining to it)
// and one TSA (a leaf, any intermediates, a root). No logs.
func keylessTrustedRoot(fulcio, tsa []*x509.Certificate) ([]byte, error) {
	fca, err := fulcioAuthority(fulcio)
	if err != nil {
		return nil, fmt.Errorf("signing.trust_bundle_pem: %w", err)
	}
	ta, err := tsaAuthority(tsa)
	if err != nil {
		return nil, fmt.Errorf("TSA chain: %w", err)
	}
	tr := &prototrustroot.TrustedRoot{
		MediaType:              trustedRootMediaType01,
		CertificateAuthorities: []*prototrustroot.CertificateAuthority{fca},
		TimestampAuthorities:   []*prototrustroot.CertificateAuthority{ta},
	}
	b, err := protojson.Marshal(tr)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := json.Indent(&out, b, "", "  "); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// trustedRootMediaType01 is sigstore-go root.TrustedRootMediaType01.
const trustedRootMediaType01 = "application/vnd.dev.sigstore.trustedroot+json;version=0.1"

// trustAuthority is the trusted-root entry sigstore-go writes for a CA
// (certificateAuthorityToProtobufCA and timestampingAuthorityToProtobufCA in
// sigstore-go v1.3.0 pkg/root/trusted_root_create.go): the chain leaf-most
// first and the root last, the subject from the root, valid from the root's
// NotBefore with no end, no URI.
func trustAuthority(rootCert *x509.Certificate, chain []*x509.Certificate) *prototrustroot.CertificateAuthority {
	org := ""
	if len(rootCert.Subject.Organization) > 0 {
		org = rootCert.Subject.Organization[0]
	}
	certs := make([]*protocommon.X509Certificate, 0, len(chain)+1)
	for _, c := range chain {
		certs = append(certs, &protocommon.X509Certificate{RawBytes: c.Raw})
	}
	certs = append(certs, &protocommon.X509Certificate{RawBytes: rootCert.Raw})
	return &prototrustroot.CertificateAuthority{
		Subject:   &protocommon.DistinguishedName{Organization: org, CommonName: rootCert.Subject.CommonName},
		ValidFor:  &protocommon.TimeRange{Start: timestamppb.New(rootCert.NotBefore)},
		CertChain: &protocommon.X509CertificateChain{Certificates: certs},
	}
}

func fulcioAuthority(certs []*x509.Certificate) (*prototrustroot.CertificateAuthority, error) {
	var roots, rest []*x509.Certificate
	for _, c := range certs {
		switch {
		case !c.IsCA:
			return nil, fmt.Errorf("%q is not a CA certificate", c.Subject.String())
		case selfSigned(c):
			roots = append(roots, c)
		default:
			rest = append(rest, c)
		}
	}
	if len(roots) != 1 {
		return nil, fmt.Errorf("holds %d self-signed roots, want exactly 1", len(roots))
	}
	inters, err := chainUnder(roots[0], rest)
	if err != nil {
		return nil, err
	}
	return trustAuthority(roots[0], inters), nil
}

func tsaAuthority(certs []*x509.Certificate) (*prototrustroot.CertificateAuthority, error) {
	var roots, cas, leaves []*x509.Certificate
	for _, c := range certs {
		switch {
		case !c.IsCA:
			leaves = append(leaves, c)
		case selfSigned(c):
			roots = append(roots, c)
		default:
			cas = append(cas, c)
		}
	}
	if len(roots) != 1 || len(leaves) != 1 {
		return nil, fmt.Errorf("the TSA chain holds %d self-signed roots and %d leaf certificates, want exactly 1 of each", len(roots), len(leaves))
	}
	chain, err := chainUnder(roots[0], append(cas, leaves[0]))
	if err != nil {
		return nil, err
	}
	if chain[0] != leaves[0] {
		return nil, errors.New("the TSA leaf is not at the end of its chain")
	}
	return trustAuthority(roots[0], chain), nil
}

// The platform's VSA is a VSA inside an attestation collection, signed
// keyless by the platform's own identity (kyverno-keyless-platform-vsa.md §1).
// collectionPredicateType is declared in inclusion_bridge.go.
const vsaPredicateType = "https://slsa.dev/verification_summary/v1"

// kyvernoPolicyRunE renders the keyless policy. A build without
// sigstore_verify has a stub that refuses (sigstore_verify_off.go).
func kyvernoPolicyRunE(cmd *cobra.Command, o kyvernoPolicyOptions) error {
	if err := o.validate(); err != nil {
		return err
	}
	in, err := discoverKeylessTrust(o.platformURL)
	if err != nil {
		return err
	}
	if o.issuer != "" {
		in.issuer = o.issuer
	}
	if in.issuer == "" {
		return errors.New("discovery names no signing.fulcio_oidc_issuer; pass --issuer")
	}
	return renderKeylessPolicy(cmd.OutOrStdout(), o, in)
}

func (o kyvernoPolicyOptions) validate() error {
	switch {
	case !o.keyless:
		return errors.New("--keyless is required: it is the only policy this command renders")
	case o.platformURL == "":
		return errors.New("--platform-url is required")
	case len(o.images) == 0:
		return errors.New("--image is required: the policy must name the images it applies to")
	case o.action != "Deny" && o.action != "Audit":
		return fmt.Errorf("--action must be Deny or Audit, got %q", o.action)
	case o.subject == "" || o.name == "":
		return errors.New("--subject and --name must not be empty")
	case o.policyDigest != "" && !isSHA256Hex(o.policyDigest):
		return fmt.Errorf("--policy-digest must be 64 lowercase hex characters, got %q", o.policyDigest)
	case o.policyDigest == "" && o.action == "Deny":
		return errors.New("--policy-digest is required with --action Deny: without it a PASSED VSA about any policy the platform evaluated admits the image")
	}
	return nil
}

// The YAML shape, field order as Kyverno documents it. Types are local so the
// output does not depend on Kyverno's API module.
type ivpolDoc struct {
	APIVersion string        `yaml:"apiVersion"`
	Kind       string        `yaml:"kind"`
	Metadata   ivpolMetadata `yaml:"metadata"`
	Spec       ivpolSpec     `yaml:"spec"`
}

type ivpolMetadata struct {
	Name      string `yaml:"name"`
	Namespace string `yaml:"namespace,omitempty"`
}

type ivpolSpec struct {
	ValidationActions    []string            `yaml:"validationActions"`
	WebhookConfiguration map[string]int      `yaml:"webhookConfiguration"`
	MatchConstraints     map[string]any      `yaml:"matchConstraints"`
	MatchImageReferences []map[string]string `yaml:"matchImageReferences"`
	ValidationConfigs    ivpolValidationCfg  `yaml:"validationConfigurations"`
	Attestors            []ivpolAttestor     `yaml:"attestors"`
	Attestations         []ivpolAttestation  `yaml:"attestations"`
	Validations          []ivpolValidation   `yaml:"validations"`
}

type ivpolValidationCfg struct {
	MutateDigest bool `yaml:"mutateDigest"`
	VerifyDigest bool `yaml:"verifyDigest"`
	Required     bool `yaml:"required"`
}

type ivpolAttestor struct {
	Name   string      `yaml:"name"`
	Cosign ivpolCosign `yaml:"cosign"`
}

type ivpolCosign struct {
	Keyless     ivpolKeyless      `yaml:"keyless"`
	CTLog       map[string]bool   `yaml:"ctlog"`
	TrustedRoot map[string]string `yaml:"trustedRoot"`
}

type ivpolKeyless struct {
	Identities []map[string]string `yaml:"identities"`
}

type ivpolAttestation struct {
	Name   string            `yaml:"name"`
	Intoto map[string]string `yaml:"intoto"`
}

type ivpolValidation struct {
	Expression string `yaml:"expression"`
	Message    string `yaml:"message"`
}

// podImages is every image a pod runs. Kyverno's images context names one
// list per container kind for a pod (pkg/cel/compiler/images.go,
// podImageExtractors), and an image in a list no validation iterates is never
// checked: init containers run before the main ones, and ephemeral containers
// are added to a running pod.
const podImages = "(images.containers + images.initContainers + images.ephemeralContainers)"

// verdictValidation admits an image whose verified collection holds a VSA
// that is PASSED and, when pinned, names the pinned policy: both on the same
// VSA, so a PASSED verdict about another policy beside a FAILED one about the
// pinned policy admits nothing. extractPayload returns only statements whose
// signature Kyverno verified against the policy's attestors; a forged PASSED
// bundle next to the platform's FAILED one is never read.
func verdictValidation(policyDigest string) ivpolValidation {
	cond := "a.type == '" + vsaPredicateType + "' && a.attestation.verificationResult == 'PASSED'"
	msg := "the platform's verdict for this image is not PASSED"
	if policyDigest != "" {
		// isSHA256Hex has held it to [0-9a-f]{64}: nothing to escape.
		cond += " && a.attestation.policy.digest.sha256 == '" + policyDigest + "'"
		msg += " under policy sha256:" + policyDigest
	}
	return ivpolValidation{
		Expression: podImages + ".all(image, extractPayload(image, attestations.vsa).predicate.attestations.exists(a, " + cond + "))",
		Message:    msg,
	}
}

func renderKeylessPolicy(w io.Writer, o kyvernoPolicyOptions, in keylessTrust) error {
	kind := "ImageValidatingPolicy"
	if o.namespace != "" {
		kind = "NamespacedImageValidatingPolicy"
	}
	globs := make([]map[string]string, 0, len(o.images))
	for _, g := range o.images {
		globs = append(globs, map[string]string{"glob": g})
	}
	doc := ivpolDoc{
		APIVersion: "policies.kyverno.io/v1",
		Kind:       kind,
		Metadata:   ivpolMetadata{Name: o.name, Namespace: o.namespace},
		Spec: ivpolSpec{
			ValidationActions:    []string{o.action},
			WebhookConfiguration: map[string]int{"timeoutSeconds": 30},
			// pods/ephemeralcontainers is how kubectl debug adds a container to
			// a running pod; matching pods alone would admit that image unchecked.
			MatchConstraints: map[string]any{"resourceRules": []map[string]any{{
				"apiGroups": []string{""}, "apiVersions": []string{"v1"},
				"operations": []string{"CREATE", "UPDATE"}, "resources": []string{"pods", "pods/ephemeralcontainers"},
			}}},
			MatchImageReferences: globs,
			// mutateDigest rewrites a tag to the digest it resolves to, so the
			// subject check below compares digests, never a tag.
			ValidationConfigs: ivpolValidationCfg{MutateDigest: true, VerifyDigest: true, Required: true},
			Attestors: []ivpolAttestor{{
				Name: "platform",
				Cosign: ivpolCosign{
					Keyless:     ivpolKeyless{Identities: []map[string]string{{"issuer": in.issuer, "subject": o.subject}}},
					CTLog:       map[string]bool{"insecureIgnoreTlog": true, "insecureIgnoreSCT": true},
					TrustedRoot: map[string]string{"value": string(in.trustedRoot)},
				},
			}},
			Attestations: []ivpolAttestation{{Name: "vsa", Intoto: map[string]string{"type": collectionPredicateType}}},
			Validations: []ivpolValidation{
				{
					Expression: podImages + ".all(image, verifyAttestationSignatures(image, attestations.vsa, [attestors.platform]) > 0)",
					Message:    "image has no VSA signed by the platform",
				},
				verdictValidation(o.policyDigest),
				{
					Expression: podImages + ".all(image, extractPayload(image, attestations.vsa).subject.exists(s, " +
						"has(s.digest.sha256) && 'sha256:' + s.digest.sha256 == image.split('@')[1]))",
					Message: "the VSA is about a different image (no subject digest is this image's digest)",
				},
			},
		},
	}
	if _, err := fmt.Fprintf(w, "# Rendered by cilock kyverno policy --keyless from %s.\n"+
		"# Trusted root: platform Fulcio CA %q and TSA %q, no logs.\n"+
		"# Design: docs/design/planned/kyverno-keyless-platform-vsa.md §2.\n",
		o.platformURL, in.fulcio[0].Subject.CommonName, in.tsaChain[0].Subject.CommonName); err != nil {
		return err
	}
	enc := yaml.NewEncoder(w)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return err
	}
	// The policy matches pods/ephemeralcontainers, which Kyverno's default
	// RBAC (chart 1.19.2) does not let its controllers read: without this
	// role the policy stays ready=false ("missing permissions"). Kyverno's
	// aggregation labels fold it into the admission and reports controllers'
	// roles. It goes after the policy so a one-document reader still gets the
	// policy.
	if err := enc.Encode(ephemeralContainersRole(o.namespace, o.name)); err != nil {
		return err
	}
	return enc.Close()
}

// ephemeralContainersRole is cluster-scoped, so its name carries the policy's
// scope: same-named policies in different namespaces each get their own, and
// deleting one manifest never takes another policy's permission with it.
// Kubernetes names cannot hold ':', so the parts cannot run together.
func ephemeralContainersRole(namespace, policyName string) clusterRoleDoc {
	scope := "cluster:" + policyName
	if namespace != "" {
		scope = "ns:" + namespace + ":" + policyName
	}
	return clusterRoleDoc{
		APIVersion: "rbac.authorization.k8s.io/v1",
		Kind:       "ClusterRole",
		Metadata: clusterRoleMetadata{
			Name: "kyverno:cilock:" + scope + ":ephemeralcontainers",
			Labels: map[string]string{
				"rbac.kyverno.io/aggregate-to-admission-controller": kyvernoAggregateOn,
				"rbac.kyverno.io/aggregate-to-reports-controller":   kyvernoAggregateOn,
			},
		},
		Rules: []clusterRoleRule{{
			APIGroups: []string{""},
			Resources: []string{"pods/ephemeralcontainers"},
			Verbs:     []string{"get", "list", "watch"},
		}},
	}
}

// kyvernoAggregateOn is the value Kyverno's RBAC aggregation labels match.
const kyvernoAggregateOn = "true"

type clusterRoleDoc struct {
	APIVersion string              `yaml:"apiVersion"`
	Kind       string              `yaml:"kind"`
	Metadata   clusterRoleMetadata `yaml:"metadata"`
	Rules      []clusterRoleRule   `yaml:"rules"`
}

type clusterRoleMetadata struct {
	Name   string            `yaml:"name"`
	Labels map[string]string `yaml:"labels"`
}

type clusterRoleRule struct {
	APIGroups []string `yaml:"apiGroups"`
	Resources []string `yaml:"resources"`
	Verbs     []string `yaml:"verbs"`
}
