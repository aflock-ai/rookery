// jade:ring local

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

package policy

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
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	mrand "math/rand"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"

	digitimestamp "github.com/digitorus/timestamp"
	"github.com/invopop/jsonschema"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/sigstore/fulcio/pkg/certificate"
)

// formal:differential cilock-policy TestFormalDifferentialRealSource
//
// The real-source arm of the policy differential. TestFormalDifferential
// hands the engine hand-built verification results (diffCVR), so the verified
// source (DSSE verification, the signed-subject guard, and the decode of the
// SIGNED payload into the Collection the verdict reads) never meets the model.
// Here every case is minted for real: the collection statement is marshalled
// and signed with dsse.Sign, raw-key signatures by ECDSA keys, certificate
// signatures by leaves under test CAs (optionally through an intermediate),
// with real RFC 3161 tokens from test TSAs at the case's times. The envelopes
// go into a MemorySource, through source.NewVerifiedSource with the
// verification options policyverify builds from the policy (its keys, roots
// and TSAs), and Policy.Verify decides, batch and streamed. The Lean side
// reads the same case JSON, where Sig.ok, chainsTo and TsToken.ok are the
// case's intent: a disagreement is a divergence on the real path.

// diffSignedChain is the material/product carrier of the real arm. It is a
// registered attestor, so the artifactsFrom chain survives the decode of the
// signed payload; the fake arm's lazyAttestor keeps its leaves in unexported
// fields that no payload carries.
const diffSignedChain = "https://example.com/chain-signed/v1"

// diffGitType is the hardened git attestation type; with the verified-commit
// marker in its body it opens the SHA-1 commit-subject arm from the signed
// payload (diffEnvelope.HardenedGit).
const diffGitType = "https://aflock.ai/attestations/git/v0.1"

type diffChainAttestor struct {
	Mats   map[string]cryptoutil.DigestSet `json:"materials"`
	Prods  map[string]attestation.Product  `json:"products"`
	Inline bool                            `json:"inline"`
}

func (a *diffChainAttestor) Name() string                                 { return "chain" }
func (a *diffChainAttestor) Type() string                                 { return diffSignedChain }
func (a *diffChainAttestor) RunType() attestation.RunType                 { return attestation.PostProductRunType }
func (a *diffChainAttestor) Schema() *jsonschema.Schema                   { return nil }
func (a *diffChainAttestor) Attest(*attestation.AttestationContext) error { return nil }
func (a *diffChainAttestor) Materials() map[string]cryptoutil.DigestSet   { return a.Mats }
func (a *diffChainAttestor) Products() map[string]attestation.Product     { return a.Prods }
func (a *diffChainAttestor) VerifyInlineLeaves() error                    { return nil }
func (a *diffChainAttestor) HasInlineLeaves() bool                        { return a.Inline }

var diffChainOnce sync.Once

func registerDiffChain() {
	diffChainOnce.Do(func() {
		attestation.RegisterAttestation(diffSignedChain, diffSignedChain, attestation.PostProductRunType,
			func() attestation.Attestor { return &diffChainAttestor{} })
	})
}

// --- trust material ---

type diffCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

type diffTSA struct {
	root, leaf *x509.Certificate
	key        *ecdsa.PrivateKey
}

// diffRealWorld is the trust material every case draws from: the raw keys,
// three roots (r0 and r1 a policy may list, r2 never listed), an
// intermediate i0 under r0, and three TSAs (t0, t1 listable, t2 never).
// Leaves are minted per case, because their windows are case times.
type diffRealWorld struct {
	keys diffKeys
	cas  map[string]diffCA
	tsas map[string]diffTSA
}

func diffMintCert(t *testing.T, tmpl *x509.Certificate, parent *diffCA) diffCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl.SerialNumber = serial
	issuer, issuerKey := tmpl, key
	if parent != nil {
		issuer, issuerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, &key.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return diffCA{cert: cert, key: key}
}

func diffCATemplate(cn string) *x509.Certificate {
	return &x509.Certificate{
		Subject:   pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
}

func newDiffRealWorld(t *testing.T, keys diffKeys) *diffRealWorld {
	t.Helper()
	registerDiffChain()
	w := &diffRealWorld{keys: keys, cas: map[string]diffCA{}, tsas: map[string]diffTSA{}}
	for _, id := range []string{"r0", "r1", "r2"} {
		w.cas[id] = diffMintCert(t, diffCATemplate("diff root "+id), nil)
	}
	r0 := w.cas["r0"]
	w.cas["i0"] = diffMintCert(t, diffCATemplate("diff intermediate i0"), &r0)
	for _, id := range []string{"t0", "t1", "t2"} {
		root := diffMintCert(t, diffCATemplate("diff tsa root "+id), nil)
		leaf := diffMintCert(t, &x509.Certificate{
			Subject:   pkix.Name{CommonName: "diff tsa " + id},
			NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
		}, &root)
		w.tsas[id] = diffTSA{root: root.cert, leaf: leaf.cert, key: leaf.key}
	}
	return w
}

func diffPEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

// diffChainsTo is the model's chain fact for a certificate the real arm
// mints: its issuing root, unless the leaf hangs off i0 and the signature does
// not present i0 (the policy roots carry no intermediates).
func diffChainsTo(c *diffCert) []string {
	if c.Inter && !c.EmbedInter {
		return nil
	}
	return []string{c.Issuer}
}

// diffStamper mints a real RFC 3161 token (digitorus, ESS signingCertificateV2)
// from one TSA at a chosen time. bad imprints other bytes than the signature,
// so the token fails TSPVerifier.Verify against its own TSA.
type diffStamper struct {
	tsa diffTSA
	at  time.Time
	bad bool
}

func (s diffStamper) Timestamp(_ context.Context, r io.Reader) ([]byte, error) {
	sig, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	if s.bad {
		sig = append([]byte("not "), sig...)
	}
	d := sha256.Sum256(sig)
	ts := digitimestamp.Timestamp{
		HashAlgorithm: crypto.SHA256, HashedMessage: d[:], Time: s.at,
		Policy:       asn1.ObjectIdentifier{2, 5, 29, 32, 0},
		Certificates: []*x509.Certificate{s.tsa.root}, AddTSACertificate: true,
	}
	resp, err := ts.CreateResponseWithOpts(s.tsa.leaf, s.tsa.key, crypto.SHA256)
	if err != nil {
		return nil, err
	}
	parsed, err := digitimestamp.ParseResponse(resp)
	if err != nil {
		return nil, err
	}
	return parsed.RawToken, nil
}

var _ timestamp.Timestamper = diffStamper{}

// --- minting a case ---

// diffAt maps a model time to the wall clock: the case's now is time.Now(),
// fixed per case when its envelopes are minted.
func diffAt(base time.Time, m int) time.Time { return base.Add(time.Duration(m) * time.Second) }

func (w *diffRealWorld) signer(t *testing.T, base time.Time, s diffSig) cryptoutil.Signer {
	t.Helper()
	if s.Cert == nil {
		sg, ok := w.keys.signers[s.Key]
		if !ok {
			t.Fatalf("no signer for key %q", s.Key)
		}
		return sg
	}
	c := s.Cert
	tmpl := &x509.Certificate{
		Subject:        pkix.Name{CommonName: c.CN, Organization: c.Orgs},
		DNSNames:       c.DNS,
		EmailAddresses: c.Emails,
		NotBefore:      diffAt(base, c.NotBefore), NotAfter: diffAt(base, c.NotAfter),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	if c.BuildSignerURI != "" {
		exts, err := certificate.Extensions{Issuer: "https://token.actions.githubusercontent.com", BuildSignerURI: c.BuildSignerURI}.Render()
		if err != nil {
			t.Fatal(err)
		}
		tmpl.ExtraExtensions = exts
	}
	for _, u := range c.URIs {
		pu, err := url.Parse(u)
		if err != nil {
			t.Fatal(err)
		}
		tmpl.URIs = append(tmpl.URIs, pu)
	}
	parent := w.cas[c.Issuer]
	var inters []*x509.Certificate
	if c.Inter {
		if c.Issuer != "r0" {
			t.Fatalf("only r0 has an intermediate, got issuer %q", c.Issuer)
		}
		parent = w.cas["i0"]
		if c.EmbedInter {
			inters = []*x509.Certificate{parent.cert}
		}
	}
	leaf := diffMintCert(t, tmpl, &parent)
	sg, err := cryptoutil.NewSigner(leaf.key, cryptoutil.SignWithCertificate(leaf.cert), cryptoutil.SignWithIntermediates(inters))
	if err != nil {
		t.Fatal(err)
	}
	return sg
}

// diffPayload is the in-toto statement the envelope signs: the subjects, one
// raw attestation per attestor (the JSON the fake arm's lazyAttestor marshals:
// name, type and any commithash, so commit binding reads the signed git
// attestors), the chain carrier, and a hardened git attestation when the case
// says the collection has one. The hardened one carries no commithash, so a
// case may not combine it with a commit binding.
func diffPayload(t *testing.T, e diffEnvelope) []byte {
	t.Helper()
	atts := make([]attestation.CollectionAttestation, 0, len(e.Attestors)+2)
	for _, a := range e.Attestors {
		body, err := json.Marshal(&lazyAttestor{AttName: "b" + strconv.Itoa(a.Body), AttType: a.Type, CommitHash: a.CommitHash})
		if err != nil {
			t.Fatal(err)
		}
		if a.Raw != "" {
			body = []byte(a.Raw)
		}
		atts = append(atts, attestation.CollectionAttestation{Type: a.Type, Attestation: attestation.NewRawAttestation(a.Type, body)})
	}
	chain := &diffChainAttestor{Mats: diffPathSets(e.Materials), Prods: map[string]attestation.Product{}, Inline: e.Inline}
	for p, ds := range diffPathSets(e.Products) {
		chain.Prods[p] = attestation.Product{Digest: ds}
	}
	atts = append(atts, attestation.CollectionAttestation{Type: diffSignedChain, Attestation: chain})
	if e.HardenedGit {
		atts = append(atts, attestation.CollectionAttestation{Type: diffGitType,
			Attestation: attestation.NewRawAttestation(diffGitType, json.RawMessage(`{"commithashverified":true}`))})
	}
	pred, err := json.Marshal(attestation.Collection{Name: e.Name, Attestations: atts})
	if err != nil {
		t.Fatal(err)
	}
	subj := make([]intoto.Subject, 0, len(e.Subjects))
	for _, s := range e.Subjects {
		subj = append(subj, intoto.Subject{Name: s.Name, Digest: map[string]string{s.Alg: s.Value}})
	}
	payload, err := json.Marshal(intoto.Statement{Type: intoto.StatementType, Subject: subj,
		PredicateType: attestation.CollectionType, Predicate: pred})
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

// envelope signs e's payload once per signature, each with its own tokens.
// A signature the case marks not OK has its bytes corrupted after signing.
func (w *diffRealWorld) envelope(t *testing.T, base time.Time, e diffEnvelope) dsse.Envelope {
	t.Helper()
	payload := diffPayload(t, e)
	env := dsse.Envelope{PayloadType: intoto.PayloadType, Payload: payload, Signatures: []dsse.Signature{}}
	for _, s := range e.Sigs {
		stampers := make([]timestamp.Timestamper, 0, len(s.Tokens))
		for _, tk := range s.Tokens {
			stampers = append(stampers, diffStamper{tsa: w.tsas[tk.TSA], at: diffAt(base, tk.Time), bad: !tk.OK})
		}
		one, err := dsse.Sign(intoto.PayloadType, bytes.NewReader(payload),
			dsse.SignWithSigners(w.signer(t, base, s)), dsse.SignWithTimestampers(stampers...))
		if err != nil {
			t.Fatal(err)
		}
		sig := one.Signatures[0]
		if !s.OK {
			sig.Signature = append([]byte(nil), sig.Signature...)
			sig.Signature[len(sig.Signature)-1] ^= 0xff
		}
		env.Signatures = append(env.Signatures, sig)
	}
	return env
}

// realPolicy is the case's policy with its trust material embedded: the
// listed keys' PEMs, the listed roots and the listed TSAs.
func (w *diffRealWorld) realPolicy(c diffCase) Policy {
	pol := diffGoPolicy(c)
	pol.PublicKeys = map[string]PublicKey{}
	for _, k := range c.Policy.Keys {
		pol.PublicKeys[k] = PublicKey{KeyID: k, Key: w.keys.pems[k]}
	}
	pol.Roots = map[string]Root{}
	for _, r := range c.Policy.Roots {
		pol.Roots[r] = Root{Certificate: diffPEM(w.cas[r].cert)}
	}
	pol.TimestampAuthorities = map[string]Root{}
	for _, ts := range c.Policy.TSAs {
		pol.TimestampAuthorities[ts] = Root{Certificate: diffPEM(w.tsas[ts].root)}
	}
	return pol
}

// diffVerifyOptions are the DSSE options policyverify builds from a policy
// (plugins/attestors/policyverify, the NewVerifiedSource call): every
// embedded key, every root and its intermediates, and one TSP verifier per TSA.
func diffVerifyOptions(t *testing.T, pol Policy) []dsse.VerificationOption {
	t.Helper()
	byID, err := pol.PublicKeyVerifiers(nil)
	if err != nil {
		t.Fatal(err)
	}
	pubkeys := make([]cryptoutil.Verifier, 0, len(byID))
	for _, v := range byID {
		pubkeys = append(pubkeys, v)
	}
	bundles, err := pol.TrustBundles()
	if err != nil {
		t.Fatal(err)
	}
	roots := make([]*x509.Certificate, 0, len(bundles))
	var inters []*x509.Certificate
	for _, b := range bundles {
		roots = append(roots, b.Root)
		inters = append(inters, b.Intermediates...)
	}
	tsas, err := pol.TimestampAuthorityTrustBundles()
	if err != nil {
		t.Fatal(err)
	}
	tsv := make([]timestamp.TimestampVerifier, 0, len(tsas))
	for _, ta := range tsas {
		certs := append([]*x509.Certificate{ta.Root}, ta.Intermediates...)
		tsv = append(tsv, timestamp.NewVerifier(timestamp.VerifyWithCerts(certs)))
	}
	return []dsse.VerificationOption{
		dsse.VerifyWithVerifiers(pubkeys...), dsse.VerifyWithRoots(roots...),
		dsse.VerifyWithIntermediates(inters...), dsse.VerifyWithTimestampVerifiers(tsv...),
	}
}

// diffBatchOnly hides VerifiedSource's SearchStream, so the engine takes the
// batch path.
type diffBatchOnly struct{ source.VerifiedSourcer }

// diffRealVerdicts mints c and returns the engine's batch and streamed
// verdicts over the real verified source.
func (w *diffRealWorld) diffRealVerdicts(t *testing.T, c diffCase) (batch, streamed bool) {
	t.Helper()
	base := time.Now().Truncate(time.Second).Add(-time.Duration(c.Options.Now) * time.Second)
	mem := source.NewMemorySource()
	for _, e := range c.Evidence {
		if e.HardenedGit && c.Options.Commit != "" {
			t.Fatalf("%s: a hardened-git envelope under a commit binding signs a git attestation the model does not see", c.Name)
		}
		if err := mem.LoadEnvelope(e.Ref, w.envelope(t, base, e)); err != nil {
			t.Fatalf("%s: load %s: %v", c.Name, e.Ref, err)
		}
	}
	return w.diffRealRun(t, c, mem)
}

func (w *diffRealWorld) diffRealRun(t *testing.T, c diffCase, src source.Sourcer) (batch, streamed bool) {
	t.Helper()
	pol := w.realPolicy(c)
	vs := source.NewVerifiedSource(src, diffVerifyOptions(t, pol)...)
	return diffGoRun(pol, c, diffBatchOnly{vs}), diffGoRun(pol, c, vs)
}

// --- certificate cases ---

func diffPick[T any](r *mrand.Rand, xs ...T) T { return xs[r.Intn(len(xs))] }

func diffRandomCC(r *mrand.Rand) *diffCC {
	return &diffCC{
		CN:     diffPick(r, "*", "builder", "build*", "BUILDER", "other"),
		Emails: diffPick(r, nil, []string{"*"}, []string{"ci@example.com"}, []string{"*@example.com"}),
		DNS:    diffPick(r, nil, nil, []string{"*"}, []string{"build.example.com"}, []string{"*.example.com"}),
		Orgs:   diffPick(r, nil, nil, []string{"*"}, []string{"TestifySec"}),
		URIs:   diffPick(r, nil, nil, []string{"*"}, []string{"https://ci.example.com/*"}),
		Roots:  diffPick(r, []string{"*"}, []string{"*"}, []string{"r0"}, []string{"r1"}, []string{"r0", "r1"}, nil),
	}
}

func diffRandomCert(r *mrand.Rand, n int) *diffCert {
	c := &diffCert{
		KeyID:  fmt.Sprintf("x509-%d", n),
		Issuer: diffPick(r, "r0", "r0", "r0", "r1", "r2"),
		CN:     diffPick(r, "builder", "builder", "other"),
		Emails: diffPick(r, nil, nil, []string{"ci@example.com"}, []string{"evil@example.org"}),
		DNS:    diffPick(r, nil, nil, []string{"build.example.com"}),
		Orgs:   diffPick(r, nil, nil, []string{"TestifySec"}),
		URIs:   diffPick(r, nil, nil, []string{"https://ci.example.com/x"}),
	}
	c.NotBefore, c.NotAfter = diffPick(r, 0, 0, 4), diffPick(r, 1000, 1000, 6)
	if c.Issuer == "r0" && r.Intn(3) == 0 {
		c.Inter, c.EmbedInter = true, r.Intn(4) != 0
	}
	c.ChainsTo = diffChainsTo(c)
	return c
}

func diffRandomTokens(r *mrand.Rand, n int) []diffToken {
	var out []diffToken
	for i := 0; i < n; i++ {
		out = append(out, diffToken{TSA: diffPick(r, "t0", "t0", "t0", "t1", "t2"), OK: r.Intn(10) != 0, Time: diffPick(r, 2, 5, 5, 9, 3000)})
	}
	return out
}

// diffCertify turns a random raw-key case into a mixed one: the policy lists
// roots and TSAs, about half the functionaries become certificate
// constraints, most signatures for a step with one become certificate
// signatures with tokens, some raw-key signatures carry tokens, and a quarter
// of the steps get a maxAge timestamp constraint.
func diffCertify(r *mrand.Rand, c diffCase) diffCase {
	c.Name = "cert-" + c.Name
	c.Policy.Roots, c.Policy.TSAs = nil, nil
	if r.Intn(7) != 0 {
		c.Policy.Roots = append(c.Policy.Roots, "r0")
	}
	if r.Intn(2) == 0 {
		c.Policy.Roots = append(c.Policy.Roots, "r1")
	}
	if r.Intn(7) != 0 {
		c.Policy.TSAs = append(c.Policy.TSAs, "t0")
	}
	if r.Intn(2) == 0 {
		c.Policy.TSAs = append(c.Policy.TSAs, "t1")
	}
	hasCert := map[string]bool{}
	steps := make([]diffStep, len(c.Policy.Steps))
	for i, s := range c.Policy.Steps {
		fs := make([]diffFunctionary, len(s.Functionaries))
		copy(fs, s.Functionaries)
		for j := range fs {
			if r.Intn(2) == 0 {
				fs[j] = diffFunctionary{CC: diffRandomCC(r)}
				hasCert[s.Name] = true
			}
		}
		s.Functionaries = fs
		if r.Intn(4) == 0 {
			m := 3600
			s.MaxAge = &m
		}
		steps[i] = s
	}
	c.Policy.Steps = steps
	evidence := make([]diffEnvelope, len(c.Evidence))
	n := 0
	for i, e := range c.Evidence {
		sigs := make([]diffSig, len(e.Sigs))
		for j, s := range e.Sigs {
			switch {
			case hasCert[e.Name] && r.Intn(10) < 7:
				n++
				tokens := diffRandomTokens(r, diffPick(r, 0, 1, 1, 1, 2))
				s = diffSig{OK: s.OK, Cert: diffRandomCert(r, n), Tokens: tokens}
			case r.Intn(3) == 0:
				s.Tokens = diffRandomTokens(r, 1)
			}
			sigs[j] = s
		}
		e.Sigs = sigs
		evidence[i] = e
	}
	c.Evidence = evidence
	return c
}

// diffCertPinnedCases pin the certificate and timestamp path, each with the
// verdict its construction intends.
func diffCertPinnedCases(keys diffKeys) ([]diffCase, []bool) {
	k, seed := keys.ids[0], hex64(0xaa)
	cert := func(mut func(*diffCert)) *diffCert {
		c := &diffCert{KeyID: "x509-pinned", Issuer: "r0", CN: "builder", NotBefore: 0, NotAfter: 1000}
		if mut != nil {
			mut(c)
		}
		c.ChainsTo = diffChainsTo(c)
		return c
	}
	tok := []diffToken{{TSA: "t0", OK: true, Time: 5}}
	mk := func(name string, cc *diffCC, sig diffSig, mut func(*diffCase)) diffCase {
		f := diffFunctionary{KeyID: k}
		if cc != nil {
			f = diffFunctionary{CC: cc}
		}
		c := diffCase{
			Name: name, Hardening: "enforce",
			Policy: diffPolicy{Expires: 1000, Keys: []string{k}, Roots: []string{"r0", "r1"}, TSAs: []string{"t0"}, Steps: []diffStep{{
				Name: "s0", Functionaries: []diffFunctionary{f}, Atts: []diffAtt{{Type: diffT0}},
				ArtifactsFrom: []string{}, AttestationsFrom: []string{},
			}}},
			Options: diffOptions{Now: 10, Seeds: []string{seed}},
			Evidence: []diffEnvelope{{
				Ref: "r", Name: "s0", Subjects: []diffSubject{{Name: "x", Alg: "sha256", Value: seed}},
				Attestors: []diffAttestor{{Type: diffT0}}, Materials: [][]interface{}{}, Products: [][]interface{}{},
				Inline: true, Sigs: []diffSig{sig},
			}},
		}
		if mut != nil {
			mut(&c)
		}
		return c
	}
	cc := func(mut func(*diffCC)) *diffCC {
		c := &diffCC{CN: "builder", Roots: []string{"r0"}}
		if mut != nil {
			mut(c)
		}
		return c
	}
	ok := func(c *diffCert, ts []diffToken) diffSig { return diffSig{OK: true, Cert: c, Tokens: ts} }
	maxAge := func(c *diffCase) { m := 3600; c.Policy.Steps[0].MaxAge = &m }
	cases := []diffCase{
		mk("cert-pass", cc(nil), ok(cert(nil), tok), nil),
		mk("cert-intermediate-presented", cc(nil), ok(cert(func(c *diffCert) { c.Inter, c.EmbedInter = true, true }), tok), nil),
		mk("cert-intermediate-withheld", cc(nil), ok(cert(func(c *diffCert) { c.Inter = true }), tok), nil),
		mk("cert-foreign-root", cc(func(c *diffCC) { c.Roots = []string{"*"} }), ok(cert(func(c *diffCert) { c.Issuer = "r2" }), tok), nil),
		mk("cert-token-after-notafter", cc(nil), ok(cert(func(c *diffCert) { c.NotAfter = 4 }), tok), nil),
		mk("cert-token-before-notbefore", cc(nil), ok(cert(func(c *diffCert) { c.NotBefore = 6 }), tok), nil),
		mk("cert-no-policy-tsa", cc(nil), ok(cert(nil), tok), func(c *diffCase) { c.Policy.TSAs = nil }),
		mk("cert-no-token", cc(nil), ok(cert(nil), nil), nil),
		mk("cert-foreign-tsa", cc(nil), ok(cert(nil), []diffToken{{TSA: "t2", OK: true, Time: 5}}), nil),
		mk("cert-bad-imprint", cc(nil), ok(cert(nil), []diffToken{{TSA: "t0", OK: false, Time: 5}}), nil),
		mk("cert-bad-signature", cc(nil), diffSig{OK: false, Cert: cert(nil), Tokens: tok}, nil),
		mk("cert-constraint-other-root", cc(func(c *diffCC) { c.Roots = []string{"r1"} }), ok(cert(nil), tok), nil),
		mk("cert-constraint-root-unlisted", cc(nil), ok(cert(nil), tok), func(c *diffCase) { c.Policy.Roots = []string{"r1"} }),
		mk("cert-cn-mismatch", cc(nil), ok(cert(func(c *diffCert) { c.CN = "other" }), tok), nil),
		mk("cert-cn-glob", cc(func(c *diffCC) { c.CN = "BUILD*" }), ok(cert(nil), tok), nil),
		mk("cert-email-unconstrained-enforce", cc(nil), ok(cert(func(c *diffCert) { c.Emails = []string{"ci@example.com"} }), tok), nil),
		mk("cert-email-unconstrained-warn", cc(nil), ok(cert(func(c *diffCert) { c.Emails = []string{"ci@example.com"} }), tok), func(c *diffCase) { c.Hardening = "warn" }),
		mk("cert-email-star", cc(func(c *diffCC) { c.Emails = []string{"*"} }), ok(cert(func(c *diffCert) { c.Emails = []string{"ci@example.com"} }), tok), nil),
		mk("cert-uri-glob", cc(func(c *diffCC) { c.URIs = []string{"https://ci.example.com/*"} }), ok(cert(func(c *diffCert) { c.URIs = []string{"https://ci.example.com/x"} }), tok), nil),
		mk("cert-second-token-in-window", cc(nil), ok(cert(func(c *diffCert) { c.NotAfter = 6 }), []diffToken{{TSA: "t0", OK: true, Time: 9}, {TSA: "t0", OK: true, Time: 5}}), nil),
		mk("cert-maxage-ok", cc(nil), ok(cert(nil), tok), maxAge),
		mk("cert-maxage-future", cc(nil), ok(cert(func(c *diffCert) { c.NotAfter = 5000 }), []diffToken{{TSA: "t0", OK: true, Time: 3000}}), maxAge),
		mk("key-token-maxage", nil, diffSig{Key: k, OK: true, Tokens: tok}, maxAge),
		mk("key-foreign-token-maxage", nil, diffSig{Key: k, OK: true, Tokens: []diffToken{{TSA: "t2", OK: true, Time: 5}}}, maxAge),
		mk("key-no-token-maxage", nil, diffSig{Key: k, OK: true}, maxAge),
	}
	want := []bool{
		true, true, false, false, false, false, false, false, false, false, false, false, false, false, true,
		// An empty list refuses a certificate that carries the field under
		// warn too: the flag only excuses an empty field (emptyConstraintOk).
		false, false, true, true, true, true, false, true, false, false,
	}
	return cases, want
}

// --- sensitivity: the source's projection is not what was signed ---

// diffLyingSource returns signed envelopes whose Statement and Collection the
// source has replaced with another decode, as an untrusted store could.
type diffLyingSource struct{ cands []source.CollectionEnvelope }

func (s diffLyingSource) Search(context.Context, string, []string, []string) ([]source.CollectionEnvelope, error) {
	return s.cands, nil
}

func (s diffLyingSource) SearchByPredicateType(context.Context, []string, []string) ([]source.StatementEnvelope, error) {
	return nil, nil
}

// diffSensitivity runs the two projection lies: the projected collection
// carries the required attestor the signed one lacks, and the projected
// statement names the seed the signed one does not. Each signed case must
// FAIL in the model and on the real arm; the projection read as the fake arm
// reads a source (a CVR built from the source's fields, signature verified)
// must PASS, or the real arm could not have been told apart from a bypass.
func diffSensitivity(t *testing.T, w *diffRealWorld) int {
	t.Helper()
	k, seed := w.keys.ids[0], hex64(0xaa)
	honest := func(name string, atts []diffAttestor, subj string) diffCase {
		return diffCase{
			Name: name, Hardening: "enforce",
			Policy: diffPolicy{Expires: 1000, Keys: []string{k}, Steps: []diffStep{{
				Name: "s0", Functionaries: []diffFunctionary{{KeyID: k}}, Atts: []diffAtt{{Type: diffT0}},
				ArtifactsFrom: []string{}, AttestationsFrom: []string{},
			}}},
			Options: diffOptions{Now: 10, Seeds: []string{seed}, TypeEqv: diffTypeEqv()},
			Evidence: []diffEnvelope{{
				Ref: "r", Name: "s0", Subjects: []diffSubject{{Name: "x", Alg: "sha256", Value: subj}},
				Attestors: atts, Materials: [][]interface{}{}, Products: [][]interface{}{},
				Inline: true, Sigs: []diffSig{{Key: k, OK: true}},
			}},
		}
	}
	type lie struct {
		signed, projected diffCase
	}
	lies := []lie{
		{honest("lie-attestor", []diffAttestor{{Type: diffT1}}, seed), honest("lie-attestor", []diffAttestor{{Type: diffT0}}, seed)},
		{honest("lie-subject", []diffAttestor{{Type: diffT0}}, hex64(0xb1)), honest("lie-subject", []diffAttestor{{Type: diffT0}}, seed)},
	}
	signed := make([]diffCase, len(lies))
	for i, l := range lies {
		signed[i] = l.signed
	}
	lean := diffLeanVerdicts(t, signed, "--fix9813")
	base := time.Now().Truncate(time.Second).Add(-10 * time.Second)
	for i, l := range lies {
		env := w.envelope(t, base, l.signed.Evidence[0])
		proj, err := source.EnvelopeToCollectionEnvelope("r", dsse.Envelope{PayloadType: intoto.PayloadType, Payload: diffPayload(t, l.projected.Evidence[0])})
		if err != nil {
			t.Fatal(err)
		}
		proj.Envelope = env
		batch, streamed := w.diffRealRun(t, l.signed, diffLyingSource{cands: []source.CollectionEnvelope{proj}})
		bypass := source.CollectionVerificationResult{CollectionEnvelope: proj, Verifiers: []cryptoutil.Verifier{w.keys.verifiers[k]}}
		bypass.Envelope = dsse.Envelope{}
		read := diffGoRun(w.realPolicy(l.signed), l.signed, &diffSource{cvrs: []source.CollectionVerificationResult{bypass}})
		if lean[i] != "false" || batch || streamed || !read {
			t.Errorf("sensitivity %s: Lean %s, real batch %v, real streamed %v, projection read %v; want false, false, false, true",
				l.signed.Name, lean[i], batch, streamed, read)
		}
	}
	return len(lies)
}

// --- the test ---

func TestFormalDifferentialRealSource(t *testing.T) {
	n, seed := *formalDiffN, *formalDiffSeed
	keys := newDiffKeys(t, 3)
	w := newDiffRealWorld(t, keys)
	r := mrand.New(mrand.NewSource(seed))
	pinned := diffPinnedCases(keys)
	certPinned, want := diffCertPinnedCases(keys)
	if len(want) != len(certPinned) {
		t.Fatalf("%d pinned certificate cases, %d intended verdicts", len(certPinned), len(want))
	}
	var random, certRandom []diffCase
	for i := 0; i < n; i++ {
		c := diffRandomCase(r, keys, i)
		random = append(random, c)
		certRandom = append(certRandom, diffCertify(r, c))
	}
	cases := append(append(append(append([]diffCase{}, pinned...), random...), certPinned...), certRandom...)
	eqv := diffTypeEqv()
	for i := range cases {
		cases[i].Options.TypeEqv = eqv
	}
	lean := diffLeanVerdicts(t, cases, "--fix9813")
	rawCount := len(pinned) + len(random)
	mismatches, passes, fakeDiffers := 0, 0, 0
	for i, c := range cases {
		batch, streamed := w.diffRealVerdicts(t, c)
		if batch {
			passes++
		}
		if batch != streamed {
			t.Errorf("%s: real batch arm %v, real streamed arm %v", c.Name, batch, streamed)
		}
		if lean[i] != strconv.FormatBool(batch) {
			mismatches++
			js, _ := json.Marshal(c)
			t.Errorf("%s: real source Go %v, Lean %s\n%s", c.Name, batch, lean[i], js)
		}
		if i >= rawCount && i < rawCount+len(certPinned) && batch != want[i-rawCount] {
			t.Errorf("%s: real source Go %v, pinned intent %v", c.Name, batch, want[i-rawCount])
		}
		if i < rawCount && diffGoVerdict(t, keys, c, false) != batch {
			fakeDiffers++
			t.Errorf("%s: fake source %v, real source %v", c.Name, !batch, batch)
		}
	}
	lies := diffSensitivity(t, w)
	t.Logf("real-source differential: %d cases (%d pinned + %d random raw-key, %d pinned + %d random certificate/TSA; seed %d), "+
		"%d Go passes, %d mismatches with the model, %d raw-key cases where the fake and real sources differ; %d projection lies refused",
		len(cases), len(pinned), len(random), len(certPinned), len(certRandom), seed, passes, mismatches, fakeDiffers, lies)
}
