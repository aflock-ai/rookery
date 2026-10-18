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
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/spf13/cobra"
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
	tr, err := root.NewTrustedRoot(root.TrustedRootMediaType01, []root.CertificateAuthority{fca}, nil, []root.TimestampingAuthority{ta}, nil)
	if err != nil {
		return nil, err
	}
	b, err := tr.MarshalJSON()
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := json.Indent(&out, b, "", "  "); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func fulcioAuthority(certs []*x509.Certificate) (*root.FulcioCertificateAuthority, error) {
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
	return &root.FulcioCertificateAuthority{Root: roots[0], Intermediates: inters, ValidityPeriodStart: roots[0].NotBefore}, nil
}

func tsaAuthority(certs []*x509.Certificate) (*root.SigstoreTimestampingAuthority, error) {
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
	return &root.SigstoreTimestampingAuthority{Root: roots[0], Intermediates: chain[1:], Leaf: leaves[0], ValidityPeriodStart: roots[0].NotBefore}, nil
}

// The platform's VSA is a VSA inside an attestation collection, signed
// keyless by the platform's own identity (kyverno-keyless-platform-vsa.md §1).
// collectionPredicateType is declared in inclusion_bridge.go.
const (
	vsaPredicateType      = "https://slsa.dev/verification_summary/v1"
	platformSignerSubject = "judge-internal@testifysec.com"
)

type kyvernoPolicyOptions struct {
	keyless      bool
	platformURL  string
	images       []string
	name         string
	namespace    string
	subject      string
	issuer       string
	action       string
	policyDigest string
}

func kyvernoPolicyCmd() *cobra.Command {
	var o kyvernoPolicyOptions
	cmd := &cobra.Command{
		Use:   "policy --keyless --platform-url URL --image GLOB",
		Short: "Render a Kyverno ImageValidatingPolicy that admits on the platform's keyless VSA",
		Long: `policy --keyless prints a Kyverno ImageValidatingPolicy (or, with --namespace, a
NamespacedImageValidatingPolicy) that admits a pod only when each image carries a PASSED
VSA signed keyless by the platform, about that image's digest. Every container kind is
checked (containers, initContainers, ephemeralContainers), on pod create and update and
on the pods/ephemeralcontainers subresource that kubectl debug writes to.

--policy-digest pins the policy: the PASSED VSA must name that policy's sha256 as
policy.digest.sha256, so a PASSED verdict about any other policy admits nothing. Deny
requires it; Audit may render without it.

The trust it needs is inline in the policy as a Sigstore trusted root, built from the
platform's discovery document: the Fulcio CA chain (signing.trust_bundle_pem) and the TSA
chain (signing.tsa_cert_chain_url). No transparency log or CT log is named, so the
policy sets insecureIgnoreTlog and insecureIgnoreSCT, and Kyverno verifies the
certificate at the RFC 3161 time. Nothing process-wide changes: every other policy on
the cluster keeps public-good Sigstore. Design:
docs/design/planned/kyverno-keyless-platform-vsa.md §2.

Kyverno still initializes its public-good TUF client for a keyless attestor, so the
cluster needs egress to it (or a mirror) even though this root is inline.

The image must carry the VSA as a Sigstore bundle referrer: cilock attach, with
--trust-bundle naming the same signing.trust_bundle_pem.`,
		Example: "  cilock kyverno policy --keyless --platform-url https://platform.testifysec.com \\\n" +
			"    --image 'registry.example.com/acme/*' --policy-digest \"$POLICY_SHA256\" > keyless-vsa.yaml",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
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
		},
	}
	cmd.Flags().BoolVar(&o.keyless, "keyless", false, "render the keyless policy (the only kind this command renders today)")
	cmd.Flags().StringVar(&o.platformURL, "platform-url", "", "the platform whose discovery document supplies the trust (https)")
	cmd.Flags().StringArrayVar(&o.images, "image", nil, "image reference glob the policy applies to (repeatable)")
	cmd.Flags().StringVar(&o.name, "name", "judge-keyless-vsa", "policy name")
	cmd.Flags().StringVar(&o.namespace, "namespace", "", "render a NamespacedImageValidatingPolicy in this namespace")
	cmd.Flags().StringVar(&o.subject, "subject", platformSignerSubject, "the signer's certificate subject (the platform signs VSAs as this identity)")
	cmd.Flags().StringVar(&o.issuer, "issuer", "", "the signer's OIDC issuer (default: discovery's signing.fulcio_oidc_issuer)")
	cmd.Flags().StringVar(&o.action, "action", "Deny", "validationActions: Deny or Audit")
	cmd.Flags().StringVar(&o.policyDigest, "policy-digest", "", "sha256 (64 lowercase hex) of the signed policy the PASSED VSA must name as policy.digest.sha256; required with --action Deny")
	return cmd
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
	return enc.Close()
}
