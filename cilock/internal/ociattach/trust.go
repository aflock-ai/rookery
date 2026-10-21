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

package ociattach

import (
	"context"
	"crypto/x509"
	"encoding/json"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/attestation/policysig"
	"github.com/aflock-ai/rookery/attestation/timestamp"
)

// ReplaceTrust is what --replace trusts to say that a VSA already attached is
// newer than the one being attached (docs/design/cilock-oci-attach.md, 8c
// rule 6). Anyone who can write to the registry can attach a VSA, and a
// timeVerified is only what its signer wrote, so a VSA counts as newer only
// when its signature chains to Roots from a certificate naming one of Emails
// or URIs (or verifies with one of Keys) under an RFC 3161 token from one of
// Timestamps. The trusted authority's genTime then bounds its timeVerified
// (8e), so it cannot be dated ahead to make every later --replace stale. With
// no trust, nothing counts as newer.
//
// A root alone vouches for nothing: a shared CA such as Fulcio issues to
// anyone who can sign in, so chaining to it says nothing about who signed
// (GHSA-mpvw-hw8p-7x27). Roots count only when Emails or URIs pin a signer.
type ReplaceTrust struct {
	Roots         []*x509.Certificate
	Intermediates []*x509.Certificate
	// Emails and URIs are the signer identities a certificate under Roots
	// must name, matched as cilock verify's --policy-emails and --policy-uris.
	Emails     []string
	URIs       []string
	Keys       []cryptoutil.Verifier
	Timestamps []timestamp.TimestampVerifier
}

// MayAdmit reports whether the VSA in env could let an image in: any result
// but FAILED. Only such a verdict is refused when an attached one cannot be
// read (8c rule 6). Writing a FAILED never admits more, and refusing it could
// leave an older PASSED as the image's only verdict.
func MayAdmit(env dsse.Envelope) bool {
	var st struct {
		Predicate struct {
			VerificationResult string `json:"verificationResult"`
		} `json:"predicate"`
	}
	if json.Unmarshal(env.Payload, &st) != nil {
		return true
	}
	return st.Predicate.VerificationResult != "FAILED"
}

// Empty reports whether t can vouch for nothing.
func (t ReplaceTrust) Empty() bool {
	return len(t.Timestamps) == 0 || (len(t.roots()) == 0 && len(t.Keys) == 0)
}

// pinsSigner reports whether Emails or URIs name a concrete signer. A list
// pins only when it is non-empty and every value is concrete: one empty value
// or one "*" matches anything, as policysig reads the list.
func (t ReplaceTrust) pinsSigner() bool {
	return pins(t.Emails) || pins(t.URIs)
}

func pins(l []string) bool {
	for _, v := range l {
		if v == "" || v == policy.AllowAllConstraint {
			return false
		}
	}
	return len(l) > 0
}

// roots is Roots when a signer is pinned, and nothing otherwise.
func (t ReplaceTrust) roots() []*x509.Certificate {
	if !t.pinsSigner() {
		return nil
	}
	return t.Roots
}

// Vouches reports whether env carries a signature t trusts under a timestamp
// t trusts. The signature check is cilock verify's policy signature check
// (policysig.VerifyPolicySignature), so a certificate under Roots must also
// name a pinned signer. A signature under a trusted key that carries no
// trusted timestamp does not vouch either: nothing would bound its time.
func (t ReplaceTrust) Vouches(env dsse.Envelope) bool {
	if t.Empty() {
		return false
	}
	roots := t.roots()
	vo := policysig.NewVerifyPolicySignatureOptions(
		policysig.VerifyWithPolicyVerifiers(t.Keys),
		policysig.VerifyWithPolicyTimestampAuthorities(t.Timestamps),
		policysig.VerifyWithPolicyCARoots(roots),
		policysig.VerifyWithPolicyCAIntermediates(t.Intermediates),
		// Set even when nothing is pinned, so no wildcard default can admit a
		// certificate; roots is then empty and no certificate chains anyway.
		policysig.VerifyWithPolicyCertConstraints("", nil, t.Emails, nil, t.URIs),
	)
	if policysig.VerifyPolicySignature(context.Background(), env, vo) != nil {
		return false
	}
	checked, err := env.Verify(
		dsse.VerifyWithVerifiers(t.Keys...),
		dsse.VerifyWithTimestampVerifiers(t.Timestamps...),
		dsse.VerifyWithRoots(roots...),
		dsse.VerifyWithIntermediates(t.Intermediates...),
	)
	if err != nil {
		return false
	}
	for _, c := range checked {
		if c.Error == nil && len(c.VerifiedTimestamps) > 0 {
			return true
		}
	}
	return false
}
