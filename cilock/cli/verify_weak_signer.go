// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"slices"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/policy"
)

// shortLivedCertMax is the longest certificate validity window verify counts as
// short-lived. Platform Fulcio leaves live minutes; a CA certificate kept beside
// a file key lives months (docs/design/planned/restricted-runner-signing.md).
const shortLivedCertMax = 24 * time.Hour

// Weak signer kinds, as reported in WeakSigner.Kind.
const (
	weakKindRawKey        = "raw-key"
	weakKindLongLivedCert = "long-lived-certificate"
)

// WeakSignerStep is a passing step whose passing collections were all admitted
// only by long-lived signers: no functionary-matched signer on any of them held
// a certificate valid for at most shortLivedCertMax. It is reported, not refused
// (#24734).
type WeakSignerStep struct {
	Step    string       `json:"step"`
	Signers []WeakSigner `json:"signers"`
}

// WeakSigner is one functionary-matched signer of a weak step.
type WeakSigner struct {
	KeyID string `json:"keyId"`
	Kind  string `json:"kind"`
}

// weakSignerKind classifies a verified signer: "" for a short-lived
// certificate, else the weak kind. It reads only the verified verifier, never
// anything the signer wrote about itself.
func weakSignerKind(v cryptoutil.Verifier) string {
	x, ok := v.(*cryptoutil.X509Verifier)
	if !ok || x.Certificate() == nil {
		return weakKindRawKey
	}
	c := x.Certificate()
	if c.NotAfter.Sub(c.NotBefore) > shortLivedCertMax {
		return weakKindLongLivedCert
	}
	return ""
}

// weakSignerReport lists, sorted by step, each passing step none of whose
// passing collections carries a short-lived-certificate signer.
func weakSignerReport(steps map[string]policy.StepResult) []WeakSignerStep {
	var out []WeakSignerStep
	for _, name := range slices.Sorted(maps.Keys(steps)) {
		if signers := stepWeakSigners(steps[name].Passed); len(signers) > 0 {
			out = append(out, WeakSignerStep{Step: name, Signers: signers})
		}
	}
	return out
}

// stepWeakSigners is the distinct weak signers of a step's passing
// collections, sorted by key ID, or nil when any of them carries a
// short-lived-certificate signer (or none passed).
func stepWeakSigners(passed []policy.PassedCollection) []WeakSigner {
	var signers []WeakSigner
	seen := map[string]bool{}
	for _, p := range passed {
		for _, v := range p.Collection.ValidFunctionaries {
			if v == nil {
				continue
			}
			kind := weakSignerKind(v)
			if kind == "" {
				return nil
			}
			kid, err := v.KeyID()
			if err != nil {
				kid = "(unreadable key id)" // still weak: the report never drops a signer it classified
			}
			if !seen[kid] {
				seen[kid] = true
				signers = append(signers, WeakSigner{KeyID: kid, Kind: kind})
			}
		}
	}
	slices.SortFunc(signers, func(a, b WeakSigner) int { return cmp.Compare(a.KeyID, b.KeyID) })
	return signers
}

// writeWeakSignerWarnings states each weak step and what would strengthen it.
func writeWeakSignerWarnings(w io.Writer, weak []WeakSignerStep) {
	for _, s := range weak {
		for _, sg := range s.Signers {
			_, _ = fmt.Fprintf(w, "WARNING: step %q passed on a %s signer (key %s) and no short-lived certificate: weaker evidence. ", s.Step, sg.Kind, shortKeyID(sg.KeyID))
			if sg.Kind == weakKindRawKey {
				_, _ = fmt.Fprint(w, "A raw key names no job and has no validity window, and verify cannot tell a KMS key from one kept in a CI variable. ")
			}
			_, _ = fmt.Fprintln(w, "Sign keyless through the platform (the CI job's OIDC token, aud sigstore) to bind the evidence to the job.")
		}
	}
}

// shortKeyID trims a key ID for a log line.
func shortKeyID(kid string) string {
	if len(kid) > 16 {
		return kid[:16]
	}
	return kid
}
