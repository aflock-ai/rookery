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
	"bytes"
	"crypto"
	"errors"
	"fmt"
	"time"

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/digitorus/timestamp"
)

// maxGenTimeLag is how long before its RFC 3161 genTime a VSA's
// timeVerified may be. A verifier signs and timestamps the summary right
// after it computes it, so a longer gap is a signer clock running slow.
var maxGenTimeLag = 5 * time.Minute

// genTimeSlack is how far after genTime a timeVerified may be: the token's
// own accuracy plus one second, because a TSA may write genTime to the second.
// Beyond that the signer's clock ran ahead of the authority's.
const genTimeSlack = time.Second

// verdictTime is what --replace orders a VSA by (design
// docs/design/cilock-oci-attach.md, 8c rule 3 and 8e).
type verdictTime struct {
	// tv is the signed timeVerified.
	tv time.Time
	// genFirst and genLast are the earliest and latest genTime of the RFC
	// 3161 tokens on the envelope's signatures; zero when it carries none,
	// or when any token does not timestamp its signature.
	genFirst, genLast time.Time
	// unorderable says why tv cannot order this VSA, and is empty when it can.
	unorderable string
}

// supersedes reports whether a VSA at a may remove one at b. Only an
// orderable VSA removes anything, so no chain of removals can come back to
// its start: every edge leaves an orderable VSA, and orderable VSAs are
// totally ordered by tv. One unorderable VSA goes only for a VSA whose every
// token the authority issued after every token of b.
func (a verdictTime) supersedes(b verdictTime) bool {
	if a.unorderable != "" {
		return false
	}
	if b.unorderable == "" {
		return a.tv.After(b.tv)
	}
	return !a.genFirst.IsZero() && !b.genLast.IsZero() && a.genFirst.After(b.genLast)
}

// crossCheck sets v's genTimes from the tokens on env's signatures and marks
// v unorderable when one does not timestamp its own signature, or when tv
// does not sit within [genTime - maxGenTimeLag, genTime + accuracy +
// genTimeSlack] of every one of them (#13535). An envelope with no token is
// left as the signer's clock alone orders it, as before.
//
// The token is checked against the certificate it carries, not against a
// trusted root. That is enough for what the check is for, a signer clock
// that is wrong: an honest authority's genTime is right regardless of who
// trusts it. It is no defence against a hostile signer, and does not need to
// be: tokens sit outside the DSSE signature, so a signer that wanted to fake
// one could strip it instead and be ordered by tv alone, and anyone who can
// write the referrers can delete one by hand anyway (8c assumption 4).
func (v *verdictTime) crossCheck(env dsse.Envelope) {
	for i, sig := range env.Signatures {
		for j, st := range sig.Timestamps {
			g, accuracy, err := genTime(st, sig.Signature)
			if err != nil {
				v.genFirst, v.genLast = time.Time{}, time.Time{}
				v.unorderable = fmt.Sprintf("signature %d timestamp %d: %v", i, j, err)
				return
			}
			if v.genFirst.IsZero() || g.Before(v.genFirst) {
				v.genFirst = g
			}
			if g.After(v.genLast) {
				v.genLast = g
			}
			switch {
			case v.unorderable != "":
			case v.tv.After(g.Add(accuracy + genTimeSlack)):
				v.unorderable = fmt.Sprintf("timeVerified %s is after the timestamp authority's genTime %s: the signer's clock ran ahead", v.tv.Format(time.RFC3339Nano), g.Format(time.RFC3339Nano))
			case g.Sub(v.tv) > maxGenTimeLag:
				v.unorderable = fmt.Sprintf("timeVerified %s is more than %s before the timestamp authority's genTime %s: the signer's clock ran behind", v.tv.Format(time.RFC3339Nano), maxGenTimeLag, g.Format(time.RFC3339Nano))
			}
		}
	}
}

// errTokenNotForSignature marks a token whose message imprint is not the
// digest of the signature it sits on.
var errTokenNotForSignature = errors.New("the RFC 3161 token does not timestamp this signature")

// genTime reads one signature timestamp and checks that it timestamps sig.
// timestamp.Parse checks the token's CMS signature against the certificate
// the token embeds.
func genTime(st dsse.SignatureTimestamp, sig []byte) (time.Time, time.Duration, error) {
	if st.Type != dsse.TimestampRFC3161 {
		return time.Time{}, 0, fmt.Errorf("timestamp type %q is not %q", st.Type, dsse.TimestampRFC3161)
	}
	ts, err := timestamp.Parse(st.Data)
	if err != nil {
		return time.Time{}, 0, fmt.Errorf("unreadable RFC 3161 token: %w", err)
	}
	switch ts.HashAlgorithm {
	case crypto.SHA256, crypto.SHA384, crypto.SHA512:
	default:
		return time.Time{}, 0, fmt.Errorf("RFC 3161 token imprint uses %v; only SHA-256/384/512 bind it", ts.HashAlgorithm)
	}
	h := ts.HashAlgorithm.New()
	h.Write(sig)
	if !bytes.Equal(h.Sum(nil), ts.HashedMessage) {
		return time.Time{}, 0, errTokenNotForSignature
	}
	return ts.Time, ts.Accuracy, nil
}
