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
	"fmt"
	"strings"
)

// The functionary and timestamp axes: raw keys, thresholds, X.509 certificate
// constraints (including URI SANs that carry an `@` ref), real RFC 3161 tokens
// inside and outside a maxAge or notBefore window, and the two timestamp
// freshness cases #19505 is about. Expected verdicts follow the engine's
// documentation: checkCertConstraint (constraints.go), TimestampConstraint
// (timestamp_constraint.go) and the pinned certificate cases of
// formal_diff_real_test.go.

const synthWorkflow = "https://github.com/acme/app/.github/workflows/release.yml@refs/heads/main"

func synthGoodCert() *synthCert {
	return &synthCert{CN: "builder", Issuer: "r0", NotBefore: -3600, NotAfter: 3600}
}

func synthGoodTokens() []synthToken { return []synthToken{{TSA: "t0", Time: -60}} }

// synthCertCase is a one-step case signed by a certificate under a constraint.
func synthCertCase(id, family string, expect bool, tag, why string, cc *synthCC, cert *synthCert, tokens []synthToken, mut func(*synthCase)) synthCase {
	axis := "functionary"
	if strings.HasPrefix(family, "timestamp") {
		axis = "timestamp"
	}
	c := synthOneStep(id, family, axis, expect, tag, why, nil, `{}`)
	c.Steps[0].Funcs = []synthFunc{{CC: cc}}
	c.Evidence[0].Sigs = []synthSig{{Cert: cert, Tokens: tokens}}
	c.Roots, c.TSAs = []string{"r0", "r1"}, []string{"t0"}
	if mut != nil {
		mut(&c)
	}
	return c
}

func synthCCr(mut func(*synthCC)) *synthCC {
	c := &synthCC{CN: "builder", Roots: []string{"r0"}}
	if mut != nil {
		mut(c)
	}
	return c
}

func synthCertV(mut func(*synthCert)) *synthCert {
	c := synthGoodCert()
	if mut != nil {
		mut(c)
	}
	return c
}

func init() { synthFamilies = append(synthFamilies, synthIdentityCases) }

func synthIdentityCases() []synthCase {
	var out []synthCase
	add := func(c synthCase) { out = append(out, c) }

	// Raw keys.
	key := func(id string, expect bool, why string, mut func(*synthCase)) {
		c := synthOneStep(id, "functionary/raw-key", "functionary", expect, tagDocumented, why, nil, `{}`)
		if mut != nil {
			mut(&c)
		}
		add(c)
	}
	key("functionary/key/pass", true, "signed by the step's functionary", nil)
	key("functionary/key/wrong-key", false, "signed by a key the step does not list", func(c *synthCase) { c.Evidence[0].Sigs = []synthSig{{Key: 1}} })
	key("functionary/key/not-in-policy", false, "the functionary's key is absent from the policy's public keys", func(c *synthCase) { c.Keys = []int{1, 2} })
	key("functionary/key/corrupt", false, "the signature bytes are corrupted", func(c *synthCase) { c.Evidence[0].Sigs = []synthSig{{Key: 0, Corrupt: true}} })
	key("functionary/key/policy-expired", false, "the policy's expiry has passed", func(c *synthCase) { c.ExpiredPolicy = true })
	key("functionary/key/second-signature-ok", true, "an extra signature by another key does not hurt", func(c *synthCase) { c.Evidence[0].Sigs = []synthSig{{Key: 1}, {Key: 0}} })
	key("functionary/key/seed-mismatch", false, "the envelope's subject is not the verify's seed", func(c *synthCase) { c.Evidence[0].Subjects = []string{synthD2} })
	two := func(id string, expect bool, why string, thr int, sigs []synthSig) {
		c := synthOneStep(id, "functionary/threshold", "functionary", expect, tagDocumented, why, nil, `{}`)
		c.Steps[0].Funcs = []synthFunc{{Key: 0}, {Key: 1}}
		c.Steps[0].Threshold = thr
		c.Evidence[0].Sigs = sigs
		add(c)
	}
	two("functionary/threshold/2of2-both", true, "two distinct signers", 2, []synthSig{{Key: 0}, {Key: 1}})
	two("functionary/threshold/2of2-one", false, "one signer of two", 2, []synthSig{{Key: 0}})
	two("functionary/threshold/2of2-same-key-twice", false, "one key signing twice fills one slot", 2, []synthSig{{Key: 0}, {Key: 0}})
	two("functionary/threshold/1of2", true, "any one functionary", 1, []synthSig{{Key: 1}})
	two("functionary/threshold/2of2-one-corrupt", false, "the second signature does not verify", 2, []synthSig{{Key: 0}, {Key: 1, Corrupt: true}})

	// X.509 certificate constraints.
	add(synthCertCase("functionary/cert/pass", "functionary/x509", true, tagDocumented, "chain, constraint and token all hold", synthCCr(nil), synthGoodCert(), synthGoodTokens(), nil))
	add(synthCertCase("functionary/cert/no-token", "functionary/x509", false, tagDocumented, "a certificate signature without a timestamp token has no time to validate the chain at", synthCCr(nil), synthGoodCert(), nil, nil))
	add(synthCertCase("functionary/cert/foreign-root", "functionary/x509", false, tagDocumented, "the leaf chains to a root the policy does not list", synthCCr(func(c *synthCC) { c.Roots = []string{"*"} }), synthCertV(func(c *synthCert) { c.Issuer = "r2" }), synthGoodTokens(), nil))
	add(synthCertCase("functionary/cert/constraint-other-root", "functionary/x509", false, tagDocumented, "the constraint names r1, the leaf chains to r0", synthCCr(func(c *synthCC) { c.Roots = []string{"r1"} }), synthGoodCert(), synthGoodTokens(), nil))
	add(synthCertCase("functionary/cert/intermediate-presented", "functionary/x509", true, tagDocumented, "the signature carries its intermediate", synthCCr(nil), synthCertV(func(c *synthCert) { c.Inter, c.EmbedInter = true, true }), synthGoodTokens(), nil))
	add(synthCertCase("functionary/cert/intermediate-withheld", "functionary/x509", false, tagDocumented, "the policy roots carry no intermediates and the signature does not present one", synthCCr(nil), synthCertV(func(c *synthCert) { c.Inter = true }), synthGoodTokens(), nil))
	add(synthCertCase("functionary/cert/cn-mismatch", "functionary/x509", false, tagDocumented, "common name differs", synthCCr(nil), synthCertV(func(c *synthCert) { c.CN = "other" }), synthGoodTokens(), nil))
	add(synthCertCase("functionary/cert/cn-glob-case", "functionary/x509", true, tagDocumented, "the glob BUILD* matches builder case-insensitively", synthCCr(func(c *synthCC) { c.CN = "BUILD*" }), synthGoodCert(), synthGoodTokens(), nil))
	add(synthCertCase("functionary/cert/email-unconstrained", "functionary/x509", false, tagDocumented, "the cert carries an email, the constraint lists none (empty field refused under enforcement)", synthCCr(nil), synthCertV(func(c *synthCert) { c.Emails = []string{"ci@example.com"} }), synthGoodTokens(), nil))
	add(synthCertCase("functionary/cert/email-star", "functionary/x509", true, tagDocumented, "the constraint's * admits any email", synthCCr(func(c *synthCC) { c.Emails = []string{"*"} }), synthCertV(func(c *synthCert) { c.Emails = []string{"ci@example.com"} }), synthGoodTokens(), nil))
	add(synthCertCase("functionary/cert/email-wrong", "functionary/x509", false, tagDocumented, "the cert's email is not the constrained one", synthCCr(func(c *synthCC) { c.Emails = []string{"ci@example.com"} }), synthCertV(func(c *synthCert) { c.Emails = []string{"evil@example.org"} }), synthGoodTokens(), nil))

	// URI SANs with an `@` ref.
	uri := func(name string, expect bool, why string, pattern, san string) {
		add(synthCertCase("functionary/cert-uri/"+name, "functionary/x509-uri", expect, tagDocumented, why,
			synthCCr(func(c *synthCC) { c.URIs = []string{pattern} }), synthCertV(func(c *synthCert) { c.URIs = []string{san} }), synthGoodTokens(), nil))
	}
	uri("exact", true, "the workflow ref is pinned and equal", synthWorkflow, synthWorkflow)
	uri("other-branch", false, "a different ref under an exact pin", synthWorkflow, "https://github.com/acme/app/.github/workflows/release.yml@refs/heads/evil")
	uri("ref-suffix", false, "main-evil is not main", synthWorkflow, synthWorkflow+"-evil")
	uri("ref-glob-heads", true, "a glob over branches", "https://github.com/acme/app/.github/workflows/release.yml@refs/heads/*", synthWorkflow)
	uri("ref-glob-tags-vs-heads", false, "a tag glob does not admit a branch ref", "https://github.com/acme/app/.github/workflows/release.yml@refs/tags/*", synthWorkflow)
	uri("repo-glob", true, "a wildcard repository with a pinned ref", "https://github.com/acme/*/.github/workflows/release.yml@refs/heads/main", synthWorkflow)
	uri("repo-glob-other-org", false, "the org is pinned", "https://github.com/acme/*/.github/workflows/release.yml@refs/heads/main", "https://github.com/evil/app/.github/workflows/release.yml@refs/heads/main")
	uri("workflow-other-file", false, "another workflow file in the same repo", synthWorkflow, "https://github.com/acme/app/.github/workflows/other.yml@refs/heads/main")
	uri("star-admits-all", true, "the constraint * admits any URI", "*", synthWorkflow)
	add(synthCertCase("functionary/cert-uri/unconstrained", "functionary/x509-uri", false, tagDocumented, "the cert carries a URI SAN and the constraint lists none",
		synthCCr(nil), synthCertV(func(c *synthCert) { c.URIs = []string{synthWorkflow} }), synthGoodTokens(), nil))
	add(synthCertCase("functionary/cert-uri/two-sans-one-matches", "functionary/x509-uri", false, tagSpec, "the cert carries two URI SANs and the constraint covers one; whether every SAN must match is a spec question",
		synthCCr(func(c *synthCC) { c.URIs = []string{synthWorkflow} }), synthCertV(func(c *synthCert) { c.URIs = []string{synthWorkflow, "https://evil.example/x@refs/heads/main"} }), synthGoodTokens(), nil))

	// Timestamps.
	maxAge := func(c *synthCase) { c.Steps[0].MaxAgeSec = 3600 }
	notBefore := func(off int) func(*synthCase) {
		return func(c *synthCase) { c.Steps[0].NotBeforeSec = &off }
	}
	tok := func(tsa string, at int) []synthToken { return []synthToken{{TSA: tsa, Time: at}} }
	tsc := func(id string, expect bool, tag, why string, cert *synthCert, tokens []synthToken, mut func(*synthCase)) {
		add(synthCertCase(id, "timestamp", expect, tag, why, synthCCr(nil), cert, tokens, mut))
	}
	wide := func(c *synthCert) { c.NotBefore, c.NotAfter = -86400*400, 86400*30 }
	tsc("timestamp/maxage/inside", true, tagDocumented, "the token is 60s old, maxAge is an hour", synthGoodCert(), tok("t0", -60), maxAge)
	tsc("timestamp/maxage/outside", false, tagDocumented, "the token is two hours old", synthCertV(func(c *synthCert) { c.NotBefore = -86400 }), tok("t0", -7200), maxAge)
	tsc("timestamp/maxage/future-token", false, tagDocumented, "a token dated after the verify's clock", synthCertV(func(c *synthCert) { c.NotAfter = 86400 }), tok("t0", 7200), maxAge)
	tsc("timestamp/maxage/earliest-token-decides", false, tagDocumented, "two tokens, one old and one fresh: the bound judges the earliest verified TSA time (#19505)", synthCertV(func(c *synthCert) { c.NotBefore = -86400 }), []synthToken{{TSA: "t0", Time: -7200}, {TSA: "t0", Time: -60}}, maxAge)
	tsc("timestamp/notbefore/inside", true, tagDocumented, "the token is after notBefore", synthGoodCert(), tok("t0", -60), notBefore(-1800))
	tsc("timestamp/notbefore/outside", false, tagDocumented, "the token is before notBefore", synthCertV(func(c *synthCert) { c.NotBefore = -86400 }), tok("t0", -7200), notBefore(-1800))
	tsc("timestamp/token/after-cert-notafter", false, tagDocumented, "the token is dated after the leaf expired", synthCertV(func(c *synthCert) { c.NotAfter = -120 }), tok("t0", -60), nil)
	tsc("timestamp/token/before-cert-notbefore", false, tagDocumented, "the token is dated before the leaf was valid", synthCertV(func(c *synthCert) { c.NotBefore = -30 }), tok("t0", -60), nil)
	tsc("timestamp/token/foreign-tsa", false, tagDocumented, "the token is from a TSA the policy does not list", synthGoodCert(), tok("t2", -60), nil)
	tsc("timestamp/token/bad-imprint", false, tagDocumented, "the token stamps other bytes", synthGoodCert(), []synthToken{{TSA: "t0", Time: -60, Bad: true}}, nil)
	tsc("timestamp/token/policy-lists-no-tsa", false, tagDocumented, "the policy trusts no TSA", synthGoodCert(), tok("t0", -60), func(c *synthCase) { c.TSAs = nil })
	tsc("timestamp/token/second-tsa-listed", true, tagDocumented, "the policy lists t1 as well and the token is from t1", synthGoodCert(), tok("t1", -60), func(c *synthCase) { c.TSAs = []string{"t0", "t1"} })

	rawTok := func(id string, expect bool, tag, why string, tokens []synthToken, mut func(*synthCase)) {
		c := synthOneStep(id, "timestamp/raw-key", "timestamp", expect, tag, why, nil, `{}`)
		c.TSAs = []string{"t0"}
		c.Evidence[0].Sigs = []synthSig{{Key: 0, Tokens: tokens}}
		if mut != nil {
			mut(&c)
		}
		add(c)
	}
	rawTok("timestamp/raw/maxage-fresh-token", true, tagSpec, "a raw-key signer with a fresh token under maxAge is admitted on main; the token proves only that the signature existed by then", tok("t0", -60), maxAge)
	rawTok("timestamp/raw/maxage-no-token", false, tagDocumented, "maxAge with no token has no time to judge", nil, maxAge)
	rawTok("timestamp/raw/maxage-foreign-token", false, tagDocumented, "the token is from an unlisted TSA", tok("t2", -60), maxAge)

	// #19505: the lower bounds judge the TSA time, which a re-stamp can move.
	// X.509 leaf valid for a year, fresh token: an old envelope re-stamped.
	tsc("timestamp/freshness/longlived-cert-fresh-token", false, tagGap, "a year-old certificate with a fresh token passes maxAge on main; the leaf's NotBefore bounds the signing time from below (#19505)", synthCertV(wide), tok("t0", -60), maxAge)
	tsc("timestamp/freshness/short-cert-fresh-token", true, tagControl, "a certificate minted a minute ago bounds its signing time", synthCertV(func(c *synthCert) { c.NotBefore = -120 }), tok("t0", -60), maxAge)
	tsc("timestamp/freshness/longlived-cert-notbefore", false, tagGap, "a year-old certificate passes a notBefore an hour ago on main (#19505)", synthCertV(wide), tok("t0", -60), notBefore(-3600))
	rawTok("timestamp/freshness/raw-key-maxage", false, tagSpec, "a raw key has no lower bound on signing time, so maxAge cannot be enforced (#19505)", tok("t0", -60), maxAge)

	out = append(out, synthCross()...)
	return synthFreshnessExpectations(out, "timestamp/notbefore/inside", "timestamp/raw/maxage-fresh-token")
}

// synthCross crosses the Rego axis with the signer axis: a representative
// (shape, variant) pair under each signer kind and timestamp constraint. The
// expected verdict is the Rego verdict ANDed with the identity verdict.
func synthCross() []synthCase {
	return synthCrossOf(synthRegoShapes(), []synthPick{{"direct", "good"}, {"direct", "missing"}, {"comprehension-count", "elem-missing-sev"}, {"ordering-lt", "string"}, {"with-input", "override-lacks-field"}}, "train")
}

type synthPick struct{ shape, variant string }

// synthCrossOf crosses the listed (shape, variant) pairs with the signer kinds.
func synthCrossOf(all []synthRegoShape, picks []synthPick, split string) []synthCase {
	shapes := map[string]synthRegoShape{}
	for _, s := range all {
		shapes[s.ID] = s
	}
	type signer struct {
		name     string
		identity bool // the identity verdict of this signer alone
		apply    func(*synthCase)
	}
	signers := []signer{
		{"raw", true, nil},
		{"x509", true, func(c *synthCase) {
			c.Steps[0].Funcs = []synthFunc{{CC: synthCCr(nil)}}
			c.Evidence[0].Sigs = []synthSig{{Cert: synthGoodCert(), Tokens: synthGoodTokens()}}
			c.Roots, c.TSAs = []string{"r0"}, []string{"t0"}
		}},
		{"x509-maxage", true, func(c *synthCase) {
			c.Steps[0].Funcs = []synthFunc{{CC: synthCCr(nil)}}
			c.Evidence[0].Sigs = []synthSig{{Cert: synthCertV(func(c *synthCert) { c.NotBefore = -120 }), Tokens: synthGoodTokens()}}
			c.Roots, c.TSAs = []string{"r0"}, []string{"t0"}
			c.Steps[0].MaxAgeSec = 3600
		}},
		{"x509-wrong-root", false, func(c *synthCase) {
			c.Steps[0].Funcs = []synthFunc{{CC: synthCCr(nil)}}
			c.Evidence[0].Sigs = []synthSig{{Cert: synthCertV(func(c *synthCert) { c.Issuer = "r2" }), Tokens: synthGoodTokens()}}
			c.Roots, c.TSAs = []string{"r0"}, []string{"t0"}
		}},
		{"raw-wrong-key", false, func(c *synthCase) { c.Evidence[0].Sigs = []synthSig{{Key: 1}} }},
	}
	var out []synthCase
	for _, p := range picks {
		sh := shapes[p.shape]
		for _, va := range sh.Vars {
			if va.Name != p.variant {
				continue
			}
			for _, sg := range signers {
				c := synthOneStep(fmt.Sprintf("cross/%s/%s/%s", p.shape, va.Name, sg.name), "cross/"+p.shape, "rego-x-signer", va.Expect && sg.identity, va.Tag, va.Why+"; signer "+sg.name,
					[]string{sh.Module}, va.Body)
				c.Split = split
				if !sg.identity {
					c.Tag = tagControl
				}
				if sg.apply != nil {
					sg.apply(&c)
				}
				out = append(out, c)
			}
		}
	}
	return out
}

// synthIdentityKnown: cases on main that differ from the expected verdict, with triage.
func init() {
	synthKnown(map[string]string{
		"timestamp/freshness/longlived-cert-fresh-token":         "gap, meant to be closed by #19505 (EnforceTimestampSignerFreshness)",
		"timestamp/freshness/longlived-cert-notbefore":           "gap, meant to be closed by #19505 (EnforceTimestampSignerFreshness)",
		"timestamp/freshness/raw-key-maxage":                     "gap, meant to be closed by #19505 (EnforceTimestampSignerFreshness)",
		"cross/comprehension-count/elem-missing-sev/raw":         "gap, meant to be closed by #19536 and #19598",
		"cross/comprehension-count/elem-missing-sev/x509":        "gap, meant to be closed by #19536 and #19598",
		"cross/comprehension-count/elem-missing-sev/x509-maxage": "gap, meant to be closed by #19536 and #19598",
		"cross/ordering-lt/string/raw":                           "gap, meant to be closed by #19524",
		"cross/ordering-lt/string/x509":                          "gap, meant to be closed by #19524",
		"cross/ordering-lt/string/x509-maxage":                   "gap, meant to be closed by #19524",
	})
}

// synthFreshnessExpectations: with EnforceTimestampSignerFreshness on, these cases are refused by
// the flag's written rule (hardening.go on #19505: "a raw or KMS key signer, which has no such
// bound, never satisfies either", and an X.509 leaf's NotBefore must be no earlier than
// now - maxAge - 5 minutes and no earlier than notBefore). With it off they pass on the TSA time.
func synthFreshnessExpectations(cs []synthCase, ids ...string) []synthCase {
	for i := range cs {
		for _, id := range ids {
			if cs[i].ID == id {
				cs[i].ExpectWith = map[string]bool{"EnforceTimestampSignerFreshness": false}
			}
		}
	}
	return cs
}
