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
	"net/url"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	digitimestamp "github.com/digitorus/timestamp"
	"github.com/invopop/jsonschema"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	metav1 "github.com/aflock-ai/rookery/attestation/policy/metav1"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/aflock-ai/rookery/attestation/timestamp"
)

// The synthetic policy-and-evidence corpus (docs/design/planned/policy-synth-corpus.md).
//
// Every case is a policy, signed DSSE evidence (real keys, certificates under
// test CAs, real RFC 3161 tokens) and verify options, with an EXPECTED verdict
// fixed by how the case was built. The cases cover what the replayed
// production corpus cannot: Rego shapes beyond one helper, evidence missing,
// null or mistyped fields, step graphs, certificate constraints with `@` URI
// refs, timestamp windows.
//
// This file is self-contained on purpose. The corpus is run on engine builds
// that predate the helpers in formal_diff_real_test.go (a candidate branch),
// by copying synth_*_test.go into that tree, so it may only use API that every
// build has.
//
// Two modes:
//   - no config file: the test runs the training split on this build's default
//     hardening and fails on any case whose verdict differs from its expected
//     one, unless synthKnownFindings names it, and on any known finding that
//     stopped being one (a ratchet in both directions);
//   - synth_run_config.json in this directory (git-ignored): the report mode a
//     runner on another build uses. It runs every listed hardening
//     configuration and prints one SYNTHROW line per case and configuration;
//     it never fails on a verdict.

// --- case model ---

const (
	synthT0 = "https://example.com/synth/t0/v1"
	synthT1 = "https://example.com/synth/t1/v1"
	// synthChain carries materials and products through the signed payload, so
	// the artifactsFrom chain survives the decode of what was signed.
	synthChainType = "https://example.com/synth/chain/v1"
)

// Tags classify what an expected verdict stands on.
const (
	// tagDocumented: the engine's own documentation names this verdict.
	tagDocumented = "documented"
	// tagGap: the intent the documentation states reaches this shape, but the
	// engine on main does not; a hardening change is meant to close it.
	tagGap = "gap"
	// tagSpec: a reading of the spec a reviewer could dispute.
	tagSpec = "spec"
	// tagControl: a case no change under test should move.
	tagControl = "control"
)

type synthCC struct {
	CN                             string
	DNS, Emails, Orgs, URIs, Roots []string
}

// synthFunc is one functionary: a raw key by index, or a certificate constraint.
type synthFunc struct {
	Key int
	CC  *synthCC
}

type synthAttReq struct {
	Type string
	Rego []string
}

type synthStep struct {
	Name             string
	Funcs            []synthFunc
	Atts             []synthAttReq
	ArtifactsFrom    []string
	AttestationsFrom []string
	AllowedUntracked []string
	MaxAgeSec        int // 0 none
	NotBeforeSec     *int
	Threshold        int
}

type synthCert struct {
	CN                      string
	Orgs, DNS, Emails, URIs []string
	Issuer                  string // r0, r1, r2
	NotBefore, NotAfter     int    // seconds from the case clock
	Inter, EmbedInter       bool
}

type synthToken struct {
	TSA  string // t0 t1 t2
	Time int    // seconds from the case clock
	Bad  bool   // imprint of other bytes
}

type synthSig struct {
	Key     int
	Cert    *synthCert
	Tokens  []synthToken
	Corrupt bool
}

type synthAtt struct {
	Type string
	Body string // JSON the attestation carries; the Rego input
}

type synthEnv struct {
	Ref      string
	Step     string
	Subjects []string // sha256 hex digests
	Atts     []synthAtt
	Mats     map[string]string // path -> sha256 hex
	Prods    map[string]string
	Inline   bool
	Sigs     []synthSig
}

type synthCase struct {
	ID, Family, Axis, Split string
	Expect                  bool
	// ExpectWith overrides Expect when the named hardening flag is on in the run: for the cases
	// a flag is about, the flag changes what the specified verdict is.
	ExpectWith    map[string]bool
	Tag, Why      string
	Steps         []synthStep
	Evidence      []synthEnv
	Roots, TSAs   []string
	Keys          []int // policy raw keys; nil means all three
	Seeds         []string
	MaxFanout     int
	RequireAll    bool
	ExpiredPolicy bool
}

var synthSeed = synthHex(0xaa)

func synthHex(b byte) string { return strings.Repeat(fmt.Sprintf("%02x", b), 32) }

// synthEnvFor builds the usual one-attestation envelope for a step, signed by key 0.
func synthEnvFor(step string, body string) synthEnv {
	return synthEnv{
		Ref: "e-" + step, Step: step, Subjects: []string{synthSeed},
		Atts: []synthAtt{{Type: synthT0, Body: body}}, Inline: true,
		Sigs: []synthSig{{Key: 0}},
	}
}

// synthOneStep is the single-step skeleton of most cases.
func synthOneStep(id, family, axis string, expect bool, tag, why string, rego []string, body string) synthCase {
	return synthCase{
		ID: id, Family: family, Axis: axis, Split: "train", Expect: expect, Tag: tag, Why: why,
		Steps:    []synthStep{{Name: "s0", Funcs: []synthFunc{{Key: 0}}, Atts: []synthAttReq{{Type: synthT0, Rego: rego}}}},
		Evidence: []synthEnv{synthEnvFor("s0", body)},
		Seeds:    []string{synthSeed},
	}
}

// --- trust material and minting ---

type synthCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

type synthTSA struct {
	root, leaf *x509.Certificate
	key        *ecdsa.PrivateKey
}

type synthWorld struct {
	ids     []string
	signers map[string]cryptoutil.Signer
	pems    map[string][]byte
	cas     map[string]synthCA
	tsas    map[string]synthTSA
}

func synthMintCert(t *testing.T, tmpl *x509.Certificate, parent *synthCA) synthCA {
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
	return synthCA{cert: cert, key: key}
}

func synthCATemplate(cn string) *x509.Certificate {
	return &x509.Certificate{
		Subject:   pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-240 * time.Hour), NotAfter: time.Now().Add(240 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
}

func newSynthWorld(t *testing.T) *synthWorld {
	t.Helper()
	synthRegisterChain()
	w := &synthWorld{signers: map[string]cryptoutil.Signer{}, pems: map[string][]byte{}, cas: map[string]synthCA{}, tsas: map[string]synthTSA{}}
	for i := 0; i < 3; i++ {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		v := cryptoutil.NewECDSAVerifier(&priv.PublicKey, crypto.SHA256)
		id, err := v.KeyID()
		if err != nil {
			t.Fatal(err)
		}
		pemBytes, err := cryptoutil.PublicPemBytes(&priv.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		w.ids = append(w.ids, id)
		w.signers[id] = cryptoutil.NewECDSASigner(priv, crypto.SHA256)
		w.pems[id] = pemBytes
	}
	for _, id := range []string{"r0", "r1", "r2"} {
		w.cas[id] = synthMintCert(t, synthCATemplate("synth root "+id), nil)
	}
	r0 := w.cas["r0"]
	w.cas["i0"] = synthMintCert(t, synthCATemplate("synth intermediate i0"), &r0)
	for _, id := range []string{"t0", "t1", "t2"} {
		root := synthMintCert(t, synthCATemplate("synth tsa root "+id), nil)
		leaf := synthMintCert(t, &x509.Certificate{
			Subject:   pkix.Name{CommonName: "synth tsa " + id},
			NotBefore: time.Now().Add(-240 * time.Hour), NotAfter: time.Now().Add(240 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
		}, &root)
		w.tsas[id] = synthTSA{root: root.cert, leaf: leaf.cert, key: leaf.key}
	}
	return w
}

func synthPEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

// synthStamper mints a real RFC 3161 token from one TSA at a chosen time.
type synthStamper struct {
	tsa synthTSA
	at  time.Time
	bad bool
}

func (s synthStamper) Timestamp(_ context.Context, r io.Reader) ([]byte, error) {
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

var _ timestamp.Timestamper = synthStamper{}

func (w *synthWorld) signer(t *testing.T, base time.Time, s synthSig) cryptoutil.Signer {
	t.Helper()
	if s.Cert == nil {
		return w.signers[w.ids[s.Key]]
	}
	c := s.Cert
	tmpl := &x509.Certificate{
		Subject:        pkix.Name{CommonName: c.CN, Organization: c.Orgs},
		DNSNames:       c.DNS,
		EmailAddresses: c.Emails,
		NotBefore:      base.Add(time.Duration(c.NotBefore) * time.Second), NotAfter: base.Add(time.Duration(c.NotAfter) * time.Second),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	for _, u := range c.URIs {
		pu, err := url.Parse(u)
		if err != nil {
			t.Fatal(err)
		}
		tmpl.URIs = append(tmpl.URIs, pu)
	}
	issuer := c.Issuer
	if issuer == "" {
		issuer = "r0"
	}
	parent := w.cas[issuer]
	var inters []*x509.Certificate
	if c.Inter {
		parent = w.cas["i0"]
		if c.EmbedInter {
			inters = []*x509.Certificate{parent.cert}
		}
	}
	leaf := synthMintCert(t, tmpl, &parent)
	sg, err := cryptoutil.NewSigner(leaf.key, cryptoutil.SignWithCertificate(leaf.cert), cryptoutil.SignWithIntermediates(inters))
	if err != nil {
		t.Fatal(err)
	}
	return sg
}

// --- the signed payload ---

type synthChainAttestor struct {
	Mats   map[string]cryptoutil.DigestSet `json:"materials"`
	Prods  map[string]attestation.Product  `json:"products"`
	Inline bool                            `json:"inline"`
}

func (a *synthChainAttestor) Name() string                                 { return "synthchain" }
func (a *synthChainAttestor) Type() string                                 { return synthChainType }
func (a *synthChainAttestor) RunType() attestation.RunType                 { return attestation.PostProductRunType }
func (a *synthChainAttestor) Schema() *jsonschema.Schema                   { return nil }
func (a *synthChainAttestor) Attest(*attestation.AttestationContext) error { return nil }
func (a *synthChainAttestor) Materials() map[string]cryptoutil.DigestSet   { return a.Mats }
func (a *synthChainAttestor) Products() map[string]attestation.Product     { return a.Prods }
func (a *synthChainAttestor) VerifyInlineLeaves() error                    { return nil }
func (a *synthChainAttestor) HasInlineLeaves() bool                        { return a.Inline }

var synthChainOnce sync.Once

func synthRegisterChain() {
	synthChainOnce.Do(func() {
		attestation.RegisterAttestation(synthChainType, synthChainType, attestation.PostProductRunType,
			func() attestation.Attestor { return &synthChainAttestor{} })
	})
}

func synthDigests(m map[string]string) map[string]cryptoutil.DigestSet {
	out := map[string]cryptoutil.DigestSet{}
	for p, h := range m {
		out[p] = cryptoutil.DigestSet{cryptoutil.DigestValue{Hash: crypto.SHA256}: h}
	}
	return out
}

func synthPayload(t *testing.T, e synthEnv) []byte {
	t.Helper()
	atts := make([]attestation.CollectionAttestation, 0, len(e.Atts)+1)
	for _, a := range e.Atts {
		if !json.Valid([]byte(a.Body)) {
			t.Fatalf("synth evidence body is not JSON: %s", a.Body)
		}
		atts = append(atts, attestation.CollectionAttestation{Type: a.Type, Attestation: attestation.NewRawAttestation(a.Type, json.RawMessage(a.Body))})
	}
	chain := &synthChainAttestor{Mats: synthDigests(e.Mats), Prods: map[string]attestation.Product{}, Inline: e.Inline}
	for p, ds := range synthDigests(e.Prods) {
		chain.Prods[p] = attestation.Product{Digest: ds}
	}
	atts = append(atts, attestation.CollectionAttestation{Type: synthChainType, Attestation: chain})
	pred, err := json.Marshal(attestation.Collection{Name: e.Step, Attestations: atts})
	if err != nil {
		t.Fatal(err)
	}
	subj := make([]intoto.Subject, 0, len(e.Subjects))
	for i, s := range e.Subjects {
		subj = append(subj, intoto.Subject{Name: fmt.Sprintf("subject-%d", i), Digest: map[string]string{"sha256": s}})
	}
	payload, err := json.Marshal(intoto.Statement{Type: intoto.StatementType, Subject: subj,
		PredicateType: attestation.CollectionType, Predicate: pred})
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

func (w *synthWorld) envelope(t *testing.T, base time.Time, e synthEnv) dsse.Envelope {
	t.Helper()
	payload := synthPayload(t, e)
	env := dsse.Envelope{PayloadType: intoto.PayloadType, Payload: payload, Signatures: []dsse.Signature{}}
	for _, s := range e.Sigs {
		stampers := make([]timestamp.Timestamper, 0, len(s.Tokens))
		for _, tk := range s.Tokens {
			stampers = append(stampers, synthStamper{tsa: w.tsas[tk.TSA], at: base.Add(time.Duration(tk.Time) * time.Second), bad: tk.Bad})
		}
		one, err := dsse.Sign(intoto.PayloadType, bytes.NewReader(payload),
			dsse.SignWithSigners(w.signer(t, base, s)), dsse.SignWithTimestampers(stampers...))
		if err != nil {
			t.Fatal(err)
		}
		sig := one.Signatures[0]
		if s.Corrupt {
			sig.Signature = append([]byte(nil), sig.Signature...)
			sig.Signature[len(sig.Signature)-1] ^= 0xff
		}
		env.Signatures = append(env.Signatures, sig)
	}
	return env
}

// policy builds the case's policy with its trust material embedded.
func (w *synthWorld) policy(c synthCase, base time.Time) Policy {
	keys := c.Keys
	if keys == nil {
		keys = []int{0, 1, 2}
	}
	pol := Policy{Steps: map[string]Step{}, PublicKeys: map[string]PublicKey{}, Roots: map[string]Root{}, TimestampAuthorities: map[string]Root{}}
	pol.Expires = metav1.Time{Time: base.Add(time.Hour)}
	if c.ExpiredPolicy {
		pol.Expires = metav1.Time{Time: base.Add(-time.Hour)}
	}
	for _, k := range keys {
		pol.PublicKeys[w.ids[k]] = PublicKey{KeyID: w.ids[k], Key: w.pems[w.ids[k]]}
	}
	for _, r := range c.Roots {
		pol.Roots[r] = Root{Certificate: synthPEM(w.cas[r].cert)}
	}
	for _, ts := range c.TSAs {
		pol.TimestampAuthorities[ts] = Root{Certificate: synthPEM(w.tsas[ts].root)}
	}
	for _, s := range c.Steps {
		st := Step{Name: s.Name, ArtifactsFrom: s.ArtifactsFrom, AttestationsFrom: s.AttestationsFrom, AllowedUntracked: s.AllowedUntracked, Threshold: s.Threshold}
		for _, f := range s.Funcs {
			if f.CC == nil {
				st.Functionaries = append(st.Functionaries, Functionary{Type: "publickey", PublicKeyID: w.ids[f.Key]})
				continue
			}
			st.Functionaries = append(st.Functionaries, Functionary{Type: "root", CertConstraint: CertConstraint{
				CommonName: f.CC.CN, DNSNames: f.CC.DNS, Emails: f.CC.Emails, Organizations: f.CC.Orgs, URIs: f.CC.URIs, Roots: f.CC.Roots,
			}})
		}
		for _, a := range s.Atts {
			att := Attestation{Type: a.Type}
			for i, m := range a.Rego {
				att.RegoPolicies = append(att.RegoPolicies, RegoPolicy{Module: []byte(m), Name: fmt.Sprintf("%s-%d.rego", s.Name, i)})
			}
			st.Attestations = append(st.Attestations, att)
		}
		if s.MaxAgeSec > 0 || s.NotBeforeSec != nil {
			tc := &TimestampConstraint{}
			if s.MaxAgeSec > 0 {
				tc.MaxAge = fmt.Sprintf("%ds", s.MaxAgeSec)
			}
			if s.NotBeforeSec != nil {
				nb := metav1.Time{Time: base.Add(time.Duration(*s.NotBeforeSec) * time.Second)}
				tc.NotBefore = &nb
			}
			st.TimestampConstraint = tc
		}
		pol.Steps[s.Name] = st
	}
	return pol
}

// verifyOptions are the DSSE options policyverify builds from a policy.
func synthVerifyOptions(t *testing.T, pol Policy) []dsse.VerificationOption {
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

// synthBatchOnly hides VerifiedSource's SearchStream so the engine takes the
// batch path.
type synthBatchOnly struct{ source.VerifiedSourcer }

// --- running a case ---

type synthStepOut struct {
	Passed   int      `json:"passed"`
	Rejected []string `json:"rejected,omitempty"`
}

// synthRow is one case under one hardening configuration. The vsaGitoid,
// recorded, replayed, error and steps keys are tools/vsa-replay's result
// format, so its compare.py reads a run of this corpus as it reads a replay:
// vsaGitoid is the case id, recorded the EXPECTED verdict.
type synthRow struct {
	VSAGitoid     string                  `json:"vsaGitoid"`
	Recorded      string                  `json:"recorded"`
	Replayed      string                  `json:"replayed"`
	Error         string                  `json:"error,omitempty"`
	Steps         map[string]synthStepOut `json:"steps,omitempty"`
	Config        string                  `json:"config"`
	Family        string                  `json:"family"`
	Axis          string                  `json:"axis"`
	Split         string                  `json:"split"`
	Tag           string                  `json:"tag"`
	Why           string                  `json:"why"`
	StreamDiffers bool                    `json:"streamDiffers,omitempty"`
}

func synthVerdict(b bool) string {
	if b {
		return "PASSED"
	}
	return "FAILED"
}

// run mints c and verifies it on the batch and the streamed path.
func (w *synthWorld) run(t *testing.T, c synthCase) synthRow {
	t.Helper()
	base := time.Now().Truncate(time.Second)
	mem := source.NewMemorySource()
	for _, e := range c.Evidence {
		if err := mem.LoadEnvelope(e.Ref, w.envelope(t, base, e)); err != nil {
			t.Fatalf("%s: load %s: %v", c.ID, e.Ref, err)
		}
	}
	pol := w.policy(c, base)
	vs := source.NewVerifiedSource(mem, synthVerifyOptions(t, pol)...)
	row := synthRow{VSAGitoid: c.ID, Recorded: synthVerdict(c.Expect), Family: c.Family, Axis: c.Axis, Split: c.Split, Tag: c.Tag, Why: c.Why}
	batch, results, err := synthVerify(pol, c, synthBatchOnly{vs})
	streamed, _, _ := synthVerify(pol, c, vs)
	row.Replayed = synthVerdict(batch)
	row.StreamDiffers = batch != streamed
	if err != nil {
		row.Error = err.Error()
	}
	row.Steps = map[string]synthStepOut{}
	for name, r := range results {
		o := synthStepOut{Passed: len(r.Passed)}
		for _, rj := range r.Rejected {
			if rj.Reason != nil {
				o.Rejected = append(o.Rejected, rj.Reason.Error())
			}
		}
		sort.Strings(o.Rejected)
		row.Steps[name] = o
	}
	return row
}

func synthVerify(pol Policy, c synthCase, src source.VerifiedSourcer) (bool, map[string]StepResult, error) {
	opts := []VerifyOption{WithVerifiedSource(src), WithSubjectDigests(c.Seeds)}
	if c.MaxFanout > 0 {
		opts = append(opts, WithMaxSubjectFanout(c.MaxFanout))
	}
	if c.RequireAll {
		opts = append(opts, WithRequireAllArtifacts())
	}
	pass, results, err := pol.Verify(context.Background(), opts...)
	return err == nil && pass, results, err
}

// --- hardening configurations ---

// synthHardening is the mode judge-api installs at startup (EnforcedHardening
// with RejectUnknownConstraintMembers observed), plus overrides by field name
// so a candidate branch's new flag needs no edit here. A name the build does
// not have is an error, not a silent no-op.
func synthHardening(overrides []string) (HardeningOptions, error) {
	h := EnforcedHardening()
	rv := reflect.ValueOf(&h).Elem()
	if f := rv.FieldByName("RejectUnknownConstraintMembers"); f.IsValid() {
		f.SetBool(false)
	}
	for _, kv := range overrides {
		name, val, _ := strings.Cut(kv, "=")
		f := rv.FieldByName(name)
		if !f.IsValid() || f.Kind() != reflect.Bool {
			return h, fmt.Errorf("hardening flag %q does not exist in this engine", name)
		}
		f.SetBool(val != "false")
	}
	return h, nil
}

type synthConfig struct {
	Label  string   `json:"label"`
	Harden []string `json:"harden"`
}

type synthRunConfig struct {
	Split   string        `json:"split"` // train, holdout, holdout-v1-contaminated or all
	Configs []synthConfig `json:"configs"`
}

// synthKnownFindings are the cases whose verdict on main differs from the
// expected one, with the triage. The default run fails when a case outside
// this set differs, and when a case in it stops differing.
var synthKnownFindings = map[string]string{}

// synthKnown records a family's known findings; each family file adds its own.
func synthKnown(m map[string]string) {
	for k, v := range m {
		synthKnownFindings[k] = v
	}
}

// synthFamilies are the case generators; each family file registers its own in init.
var synthFamilies []func() []synthCase

func synthAllCases() []synthCase {
	all := make([]synthCase, 0, 512)
	for _, f := range synthFamilies {
		all = append(all, f()...)
	}
	return all
}

func TestSynthCorpus(t *testing.T) {
	cfg := synthRunConfig{Split: "train", Configs: []synthConfig{{Label: "default"}}}
	report := false
	if b, err := os.ReadFile("synth_run_config.json"); err == nil {
		if err := json.Unmarshal(b, &cfg); err != nil {
			t.Fatalf("synth_run_config.json: %v", err)
		}
		report = true
		labels := map[string]bool{}
		for _, c := range cfg.Configs {
			if labels[c.Label] {
				t.Fatalf("synth_run_config.json names the configuration %q twice; its rows would pool under one label", c.Label)
			}
			labels[c.Label] = true
		}
	}
	all := synthAllCases()
	seen := map[string]bool{}
	var cases []synthCase
	for _, c := range all {
		if seen[c.ID] {
			t.Fatalf("duplicate case id %s", c.ID)
		}
		seen[c.ID] = true
		if cfg.Split == "all" || c.Split == cfg.Split {
			cases = append(cases, c)
		}
	}
	w := newSynthWorld(t)
	prev := Hardening()
	defer SetHardening(prev)
	for _, conf := range cfg.Configs {
		h, err := synthHardening(conf.Harden)
		if err != nil {
			if report {
				fmt.Printf("SYNTHUNSUPPORTED %s %v\n", conf.Label, err)
				continue
			}
			t.Fatal(err)
		}
		SetHardening(h)
		mismatch, stale := 0, 0
		for _, c := range cases {
			row := w.run(t, c)
			row.Config = conf.Label
			for _, f := range conf.Harden {
				name, val, _ := strings.Cut(f, "=")
				if want, ok := c.ExpectWith[name]; ok && val != "false" {
					row.Recorded = synthVerdict(want)
				}
			}
			if report {
				b, _ := json.Marshal(row)
				fmt.Printf("SYNTHROW %s\n", b)
				continue
			}
			_, known := synthKnownFindings[c.ID]
			switch {
			case row.Recorded != row.Replayed && !known:
				mismatch++
				t.Errorf("%s (%s/%s): expected %s, engine %s: %s\n  why: %s\n  error: %s", c.ID, c.Family, c.Axis, row.Recorded, row.Replayed, c.Tag, c.Why, row.Error)
			case row.Recorded == row.Replayed && known:
				stale++
				t.Errorf("%s: listed in synthKnownFindings but the engine now agrees with the expected verdict; remove it", c.ID)
			}
			if row.StreamDiffers {
				t.Errorf("%s: batch and streamed verdicts differ", c.ID)
			}
		}
		t.Logf("synth corpus [%s]: %d cases (%s split), %d unexpected mismatches, %d stale findings", conf.Label, len(cases), cfg.Split, mismatch, stale)
	}
	if report {
		fmt.Printf("SYNTHDONE %d cases\n", len(cases))
	}
}
