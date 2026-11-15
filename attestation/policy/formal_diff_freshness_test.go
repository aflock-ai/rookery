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
	"encoding/json"
	"fmt"
	mrand "math/rand"
	"sort"
	"strconv"
	"testing"
	"time"

	metav1 "github.com/aflock-ai/rookery/attestation/policy/metav1"

	"github.com/aflock-ai/rookery/attestation/source"
)

// formal:differential cilock-policy TestFormalDifferentialSignerFreshness
//
// EnforceTimestampSignerFreshness against the Lean model, on the real source:
// every envelope is signed with dsse.Sign, raw keys by ECDSA keys, certificates
// by leaves under test CAs whose NotBefore the case chooses, tokens from real
// test TSAs at the case's times. A grid crosses the flag (on, off), the
// timestampConstraint (maxAge, notBefore, both, notAfter only, none), the
// signer shape (raw key; certificate issued long before, just before and just
// inside the window, at the policy's notBefore; several signers where only
// some are functionary-matched or only some pass their own Check) and the
// token time. Random cases from the existing generator are re-run with the
// flag on, notBefore and notAfter added to a third of their steps.
//
// The clock. The engine reads time.Now() once per verify, a few milliseconds
// to a couple of seconds after the case's base (the instant the envelopes are
// minted from, truncated to the second, minus Options.Now), and the model reads
// Options.Now exactly. So a bound that involves the clock (now − maxAge − 5m)
// is exercised with a 60 second margin on each side, never at the boundary;
// the exact boundary is a kernel-decided fact (skew_boundary). A bound against
// a fixed instant (the policy's notBefore, notAfter) is exact: the policy's
// instants and the tokens and certificates are all minted from one base, so a
// NotBefore equal to the policy's notBefore is exercised at equality.
//
// Not covered here: two signatures by one key (the model's per-key-id
// dedupe and merged times) because the real arm mints a fresh key per leaf, a
// KMS signer (the engine treats it as any non-X.509 verifier, as a raw key;
// the model has one non-certificate credential), and an unparsable maxAge.

const (
	freshNow     = 10000
	freshMaxAge  = 3600
	freshNB      = 9000  // the policy's notBefore
	freshNA      = 12000 // the policy's notAfter
	freshCertEnd = 20000
)

// freshSigner is one signature of a case: a raw key, or a certificate with
// CN, NotBefore and one token time (0 for no token).
type freshSigner struct {
	raw   bool
	cn    string
	nb    int
	token int
}

type freshConstraint struct {
	name                        string
	maxAge, notBefore, notAfter bool
}

// freshKind is the signer kind of a shape: raw, cert or mixed.
func freshKind(sh freshShape) string {
	raw, cert := 0, 0
	for _, sg := range sh.sigs {
		if sg.raw {
			raw++
		} else {
			cert++
		}
	}
	switch {
	case cert == 0:
		return "raw"
	case raw == 0:
		return "cert"
	}
	return "mixed"
}

// freshNBPos buckets the earliest certificate NotBefore of a shape against the
// bounds the flag reads: now - maxAge - 5m (6100) and the policy's notBefore.
func freshNBPos(sh freshShape) string {
	pos := "no-cert"
	min := -1
	for _, sg := range sh.sigs {
		if !sg.raw && (min < 0 || sg.nb < min) {
			min = sg.nb
		}
	}
	switch {
	case min < 0:
	case min < freshNow-freshMaxAge-300:
		pos = "before-maxage-bound"
	case min < freshNB:
		pos = "inside-maxage-bound,before-policy-notBefore"
	default:
		pos = "at-or-after-policy-notBefore"
	}
	return pos
}

func freshConstraints() []freshConstraint {
	return []freshConstraint{
		{"maxage", true, false, false},
		{"notbefore", false, true, false},
		{"both", true, true, false},
		{"notafter", false, false, true},
		{"maxage-notafter", true, false, true},
		{"none", false, false, false},
	}
}

// freshShape is a named set of signatures and the functionaries the step
// trusts: a certificate constraint on CN "builder" and/or the raw key.
type freshShape struct {
	name     string
	sigs     []freshSigner
	certFunc bool
	rawFunc  bool
}

func freshShapes() []freshShape {
	out := make([]freshShape, 0, 32)
	// One certificate, by NotBefore: far before the maxAge window, 60s before
	// and 60s inside the now − maxAge − 5m bound (6100), at the policy's
	// notBefore (9000), just before it, and keyless-fresh. Two token times.
	for _, nb := range []int{100, 6040, 6160, 8940, 9000, 9060, 9990} {
		for _, tk := range []int{9995, 9000} {
			out = append(out, freshShape{name: fmt.Sprintf("cert-nb%d-tok%d", nb, tk),
				sigs: []freshSigner{{cn: "builder", nb: nb, token: tk}}, certFunc: true})
		}
	}
	rawK := freshSigner{raw: true, token: 9995}
	out = append(out,
		freshShape{name: "raw-tok9995", sigs: []freshSigner{rawK}, rawFunc: true},
		freshShape{name: "raw-tok9000", sigs: []freshSigner{{raw: true, token: 9000}}, rawFunc: true},
		freshShape{name: "raw-no-token", sigs: []freshSigner{{raw: true}}, rawFunc: true},
		freshShape{name: "cert-no-token", sigs: []freshSigner{{cn: "builder", nb: 9990}}, certFunc: true},
		// Two certificates, one stale (re-stamped) and one issued inside the
		// window: the fresh one carries the step.
		freshShape{name: "stale+fresh", sigs: []freshSigner{{cn: "builder", nb: 100, token: 9995}, {cn: "builder", nb: 9990, token: 9995}}, certFunc: true},
		// The fresh certificate is not functionary-matched (CN other): only
		// the stale one counts, so the flag refuses.
		freshShape{name: "stale+fresh-unmatched", sigs: []freshSigner{{cn: "builder", nb: 100, token: 9995}, {cn: "other", nb: 9990, token: 9995}}, certFunc: true},
		// A stale certificate with a trusted raw key beside it.
		freshShape{name: "stale+raw", sigs: []freshSigner{{cn: "builder", nb: 100, token: 9995}, rawK}, certFunc: true, rawFunc: true},
		freshShape{name: "fresh+raw", sigs: []freshSigner{{cn: "builder", nb: 9990, token: 9995}, rawK}, certFunc: true, rawFunc: true},
		// The fresh certificate's own token is after notAfter (and in the
		// future of the clock), so its own Check fails, while the joint
		// earliest (the raw key's) passes: the per-signer Check refuses what
		// the joint Check admits.
		freshShape{name: "fresh-late-token+raw", sigs: []freshSigner{{cn: "builder", nb: 9990, token: 12500}, rawK}, certFunc: true, rawFunc: true},
		freshShape{name: "fresh-late-token", sigs: []freshSigner{{cn: "builder", nb: 9990, token: 12500}}, certFunc: true},
		// A raw key whose token passes the constraint, with an unmatched stale
		// certificate beside it.
		freshShape{name: "raw+stale-unmatched", sigs: []freshSigner{rawK, {cn: "builder", nb: 100, token: 9995}}, rawFunc: true},
	)
	return out
}

// freshCase builds one case of the grid. Certificates are numbered so each
// signature has its own label (the real arm mints a fresh key per leaf).
func freshCase(keys diffKeys, name string, flag bool, con freshConstraint, sh freshShape) diffCase {
	k, seed := keys.ids[0], hex64(0xaa)
	var fs []diffFunctionary
	if sh.certFunc {
		fs = append(fs, diffFunctionary{CC: &diffCC{CN: "builder", Roots: []string{"r0"}}})
	}
	if sh.rawFunc {
		fs = append(fs, diffFunctionary{KeyID: k})
	}
	st := diffStep{Name: "s0", Functionaries: fs, Atts: []diffAtt{{Type: diffT0}}, ArtifactsFrom: []string{}, AttestationsFrom: []string{}}
	ma, nb, na := freshMaxAge, freshNB, freshNA
	if con.maxAge {
		st.MaxAge = &ma
	}
	if con.notBefore {
		st.NotBefore = &nb
	}
	if con.notAfter {
		st.NotAfter = &na
	}
	var sigs []diffSig
	for i, sg := range sh.sigs {
		var toks []diffToken
		if sg.token != 0 {
			toks = []diffToken{{TSA: "t0", OK: true, Time: sg.token}}
		}
		if sg.raw {
			sigs = append(sigs, diffSig{Key: k, OK: true, Tokens: toks})
			continue
		}
		c := &diffCert{KeyID: fmt.Sprintf("x509-%s-%d", name, i), Issuer: "r0", CN: sg.cn, NotBefore: sg.nb, NotAfter: freshCertEnd}
		c.ChainsTo = diffChainsTo(c)
		sigs = append(sigs, diffSig{OK: true, Cert: c, Tokens: toks})
	}
	return diffCase{
		Name: name, Hardening: "enforce", SignerFreshness: flag,
		Policy:  diffPolicy{Expires: 100000, Keys: []string{k}, Roots: []string{"r0", "r1"}, TSAs: []string{"t0"}, Steps: []diffStep{st}},
		Options: diffOptions{Now: freshNow, Seeds: []string{seed}, TypeEqv: diffTypeEqv()},
		Evidence: []diffEnvelope{{
			Ref: "r", Name: "s0", Subjects: []diffSubject{{Name: "x", Alg: "sha256", Value: seed}},
			Attestors: []diffAttestor{{Type: diffT0}}, Materials: [][]interface{}{}, Products: [][]interface{}{},
			Inline: true, Sigs: sigs,
		}},
	}
}

// diffFreshVerdicts mints c from one base and returns the engine's batch and
// streamed verdicts. It writes the policy's notBefore and notAfter instants
// from that base into the engine's policy: diffGoPolicy sets only maxAge.
func (w *diffRealWorld) diffFreshVerdicts(t *testing.T, c diffCase) (batch, streamed bool) {
	t.Helper()
	base := time.Now().Truncate(time.Second).Add(-time.Duration(c.Options.Now) * time.Second)
	mem := source.NewMemorySource()
	for _, e := range c.Evidence {
		if e.HardenedGit && c.Options.Commit != "" {
			t.Fatalf("%s: hardened git under a commit binding", c.Name)
		}
		if err := mem.LoadEnvelope(e.Ref, w.envelope(t, base, e)); err != nil {
			t.Fatalf("%s: load %s: %v", c.Name, e.Ref, err)
		}
	}
	pol := w.realPolicy(c)
	for _, s := range c.Policy.Steps {
		if s.NotBefore == nil && s.NotAfter == nil {
			continue
		}
		st := pol.Steps[s.Name]
		if st.TimestampConstraint == nil {
			st.TimestampConstraint = &TimestampConstraint{}
		}
		if s.NotBefore != nil {
			st.TimestampConstraint.NotBefore = &metav1.Time{Time: diffAt(base, *s.NotBefore)}
		}
		if s.NotAfter != nil {
			st.TimestampConstraint.NotAfter = &metav1.Time{Time: diffAt(base, *s.NotAfter)}
		}
		pol.Steps[s.Name] = st
	}
	vs := source.NewVerifiedSource(mem, diffVerifyOptions(t, pol)...)
	return diffGoRun(pol, c, diffBatchOnly{vs}), diffGoRun(pol, c, vs)
}

// freshRandom re-runs a random raw-key and a random certificate case with the
// flag on, and adds notBefore and notAfter (small instants, so the cases'
// certificates at 0 and 4 and tokens at 2, 5, 9 straddle them) to a third of
// the steps.
func freshRandom(r *mrand.Rand, keys diffKeys, i int) []diffCase {
	base := diffRandomCase(r, keys, i)
	cert := diffCertify(r, diffRandomCase(r, keys, i))
	out := make([]diffCase, 0, 2)
	for _, c := range []diffCase{base, cert} {
		c.Name = fmt.Sprintf("fresh-%s", c.Name)
		c.SignerFreshness = r.Intn(5) != 0
		steps := make([]diffStep, len(c.Policy.Steps))
		for k, s := range c.Policy.Steps {
			if r.Intn(3) == 0 {
				nb := []int{3, 5}[r.Intn(2)]
				s.NotBefore = &nb
			}
			if r.Intn(6) == 0 {
				na := []int{6, 9}[r.Intn(2)]
				s.NotAfter = &na
			}
			steps[k] = s
		}
		c.Policy.Steps = steps
		c.Options.TypeEqv = diffTypeEqv()
		out = append(out, c)
	}
	return out
}

func TestFormalDifferentialSignerFreshness(t *testing.T) {
	n, seed := *formalDiffN, *formalDiffSeed
	keys := newDiffKeys(t, 3)
	w := newDiffRealWorld(t, keys)
	r := mrand.New(mrand.NewSource(seed))

	var cases []diffCase
	dims := map[string][2]int{} // cases, Go passes
	dimOf := map[string]string{}
	grid := 0
	for _, con := range freshConstraints() {
		for _, sh := range freshShapes() {
			for _, flag := range []bool{false, true} {
				nm := fmt.Sprintf("grid-%s-%s-flag%v", con.name, sh.name, flag)
				cases = append(cases, freshCase(keys, nm, flag, con, sh))
				dimOf[nm] = fmt.Sprintf("flag=%-5v bound=%-15s kind=%-5s notBefore=%s", flag, con.name, freshKind(sh), freshNBPos(sh))
				grid++
			}
		}
	}
	for i := 0; i < n; i++ {
		cases = append(cases, freshRandom(r, keys, i)...)
	}

	lean := diffLeanVerdicts(t, cases, "--fix9813")
	pinned := map[string]bool{
		// The re-timestamp attack: a certificate issued at 100, valid past the
		// clock, stamped five seconds ago. maxAge alone admits it.
		"grid-maxage-cert-nb100-tok9995-flagfalse": true,
		"grid-maxage-cert-nb100-tok9995-flagtrue":  false,
		// A keyless certificate issued inside the window passes with the flag on.
		"grid-maxage-cert-nb9990-tok9995-flagtrue": true,
		// 60s inside and outside the now − maxAge − 5m bound.
		"grid-maxage-cert-nb6160-tok9995-flagtrue": true,
		"grid-maxage-cert-nb6040-tok9995-flagtrue": false,
		// A raw key passes maxAge without the flag and never with it.
		"grid-maxage-raw-tok9995-flagfalse": true,
		"grid-maxage-raw-tok9995-flagtrue":  false,
		// notBefore: a certificate at the policy's notBefore passes, just before refuses.
		"grid-notbefore-cert-nb9000-tok9000-flagtrue": true,
		"grid-notbefore-cert-nb8940-tok9995-flagtrue": false,
		// notAfter is an upper bound: not read, so a raw key passes with the flag on.
		"grid-notafter-raw-tok9000-flagtrue": true,
		// No constraint: the flag reads nothing.
		"grid-none-raw-tok9995-flagtrue": true,
	}
	seen := map[string]bool{}
	mismatches, passes, refusedByFlag := 0, 0, 0
	byName := map[string]string{}
	goVerdicts := make([]bool, len(cases))
	flagged := 0
	for i, c := range cases {
		batch, streamed := w.diffFreshVerdicts(t, c)
		goVerdicts[i] = batch
		if c.SignerFreshness {
			flagged++
		}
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
		byName[c.Name] = lean[i]
		if d, ok := dimOf[c.Name]; ok {
			v := dims[d]
			v[0]++
			if batch {
				v[1]++
			}
			dims[d] = v
		}
		if want, ok := pinned[c.Name]; ok {
			seen[c.Name] = true
			if batch != want {
				t.Errorf("%s: real source Go %v, pinned intent %v", c.Name, batch, want)
			}
		}
	}
	for name := range pinned {
		if !seen[name] {
			t.Errorf("pinned case %s was not generated", name)
		}
	}
	// Sensitivity: the same cases with the flag stripped from the model's input
	// must disagree with the engine somewhere, or a zero mismatch count above
	// says nothing about the flag.
	stripped := make([]diffCase, len(cases))
	copy(stripped, cases)
	for i := range stripped {
		stripped[i].SignerFreshness = false
	}
	blind := diffLeanVerdicts(t, stripped, "--fix9813")
	blindDiffers := 0
	for i := range cases {
		if blind[i] != strconv.FormatBool(goVerdicts[i]) {
			blindDiffers++
		}
	}
	if blindDiffers == 0 {
		t.Errorf("a model that ignores the flag agrees with the engine on every case: the harness cannot see the flag")
	}
	// The flag only refuses: no grid case passes with it on and fails off, and
	// the model sees both directions of the difference.
	for _, con := range freshConstraints() {
		for _, sh := range freshShapes() {
			off := byName[fmt.Sprintf("grid-%s-%s-flag%v", con.name, sh.name, false)]
			on := byName[fmt.Sprintf("grid-%s-%s-flag%v", con.name, sh.name, true)]
			switch {
			case on == "true" && off == "false":
				t.Errorf("grid %s/%s: passes with the flag on and fails with it off", con.name, sh.name)
			case on == "false" && off == "true":
				refusedByFlag++
			}
		}
	}
	if refusedByFlag == 0 {
		t.Errorf("no grid case is refused by the flag and admitted without it: the harness cannot see the flag")
	}
	keysSorted := make([]string, 0, len(dims))
	for k := range dims {
		keysSorted = append(keysSorted, k)
	}
	sort.Strings(keysSorted)
	for _, k := range keysSorted {
		t.Logf("grid cell %s: %d cases, %d Go passes", k, dims[k][0], dims[k][1])
	}
	t.Logf("signer-freshness differential: %d cases (%d grid over %d constraints x %d signer shapes x flag on/off, %d random with the flag mostly on; seed %d), "+
		"%d Go passes, %d mismatches with the model, %d grid pairs refused only by the flag, %d cases run with the flag on, "+
		"%d on which a model that ignores it disagrees with the engine",
		len(cases), grid, len(freshConstraints()), len(freshShapes()), len(cases)-grid, seed, passes, mismatches, refusedByFlag,
		flagged, blindDiffers)
}
