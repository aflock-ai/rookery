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
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/source"
)

// maxAgePublicKeyWarnKey prefixes the warnGlobOnce key for the load-time
// warning on a step that sets maxAge and trusts a publickey functionary.
const maxAgePublicKeyWarnKey = "maxage-publickey|"

// checkTimestampConstraint is the step-level timestampConstraint check:
// TimestampConstraint.Check on the functionary-matched TSA times and, under
// EnforceTimestampSignerFreshness, a functionary-matched signer whose credential
// bounds its signing time from below and whose own TSA times meet the
// constraint. With the flag off it is exactly Check.
func (step Step) checkTimestampConstraint(statement source.CollectionVerificationResult, now time.Time) error {
	if err := step.TimestampConstraint.Check(functionaryTimestamps(statement), now); err != nil {
		return err
	}
	if !step.TimestampConstraint.signerFreshnessApplies() {
		return nil
	}
	var reasons []string
	seen := map[string]bool{}
	for _, v := range statement.ValidFunctionaries {
		if v == nil {
			continue
		}
		kid, err := v.KeyID()
		if err != nil || seen[kid] {
			continue
		}
		seen[kid] = true
		err = step.TimestampConstraint.checkSignerFreshness(v, now)
		if err == nil {
			err = step.TimestampConstraint.Check(statement.VerifiedTimestampsByKeyID[kid], now)
		}
		if err == nil {
			return nil
		}
		reasons = append(reasons, fmt.Sprintf("key %s: %v", shortKey(kid), err))
	}
	if len(reasons) == 0 {
		return fmt.Errorf("%s needs a functionary-matched signer that bounds its signing time from below, and none could be read", step.TimestampConstraint.lowerBounds())
	}
	return fmt.Errorf("no functionary-matched signer bounds its signing time for %s: %s", step.TimestampConstraint.lowerBounds(), strings.Join(reasons, "; "))
}

// signerFreshnessApplies reports whether EnforceTimestampSignerFreshness reads
// this constraint: the flag is on and the constraint sets a lower bound on the
// signing time (maxAge or notBefore). notAfter is an upper bound, which a TSA
// token does prove, so it is not read.
func (c *TimestampConstraint) signerFreshnessApplies() bool {
	return c != nil && (c.MaxAge != "" || c.NotBefore != nil) && Hardening().EnforceTimestampSignerFreshness
}

// lowerBounds names the lower bounds the constraint sets, for messages.
func (c *TimestampConstraint) lowerBounds() string {
	switch {
	case c.MaxAge != "" && c.NotBefore != nil:
		return "maxAge and notBefore"
	case c.MaxAge != "":
		return "maxAge"
	default:
		return "notBefore"
	}
}

// checkSignerFreshness refuses a signer whose credential does not bound its
// signing time from below to within the constraint's lower bounds
// (EnforceTimestampSignerFreshness). A TSA token is only an upper bound and can
// be replaced on old signature bytes, so the lower bound has to come from the
// credential: an X.509 leaf cannot have signed before its NotBefore. A raw or
// KMS key has no such bound. Returns nil when the flag is off or the
// constraint sets neither maxAge nor notBefore.
//
// The leaf NotBefore is a lower bound on the signing time only when the
// leaf's key is new with the certificate (keyless: one key per signature).
// The certificate is unsigned envelope data, so a certificate re-issued over
// the same key can be swapped onto an old signature; for such a CA the bound
// is only as good as the CA's key-reuse policy.
func (c *TimestampConstraint) checkSignerFreshness(v cryptoutil.Verifier, now time.Time) error {
	if !c.signerFreshnessApplies() {
		return nil
	}
	x, ok := v.(*cryptoutil.X509Verifier)
	if !ok || x.Certificate() == nil {
		return fmt.Errorf("raw-key signatures carry no lower bound on signing time, so %s cannot be enforced; sign keylessly or drop %s", c.lowerBounds(), c.lowerBounds())
	}
	nb := x.Certificate().NotBefore
	if c.MaxAge != "" {
		maxAge, err := time.ParseDuration(c.MaxAge)
		if err != nil {
			return fmt.Errorf("timestampConstraint maxAge %q is not a valid Go duration: %w", c.MaxAge, err)
		}
		if nb.Before(now.Add(-maxAge - maxClockSkew)) {
			return fmt.Errorf("signing certificate NotBefore %s is earlier than now − maxAge %s − %s, so a re-stamped old signature cannot be told from a fresh one and maxAge cannot be enforced; sign with a certificate issued within maxAge (keyless) or drop maxAge",
				nb.Format(time.RFC3339), maxAge, maxClockSkew)
		}
	}
	if c.NotBefore != nil && nb.Before(c.NotBefore.Time) {
		return fmt.Errorf("signing certificate NotBefore %s is earlier than the policy's notBefore %s, so a re-stamped older signature cannot be told from a later one and notBefore cannot be enforced; sign with a certificate issued after notBefore (keyless) or drop notBefore",
			nb.Format(time.RFC3339), c.NotBefore.Format(time.RFC3339))
	}
	return nil
}

// warnMaxAgePublicKey warns once per (step, key) when a step sets maxAge and
// trusts a publickey functionary: maxAge bounds the TSA time, and a raw key
// signature can be re-stamped, so the bound does not reach the signing time.
func warnMaxAgePublicKey(name string, step Step) {
	if step.TimestampConstraint == nil || step.TimestampConstraint.MaxAge == "" {
		return
	}
	for _, f := range step.Functionaries {
		if f.Type != "publickey" && f.PublicKeyID == "" {
			continue
		}
		warnGlobOnce(maxAgePublicKeyWarnKey+name+"|"+f.PublicKeyID,
			"step %q sets timestampConstraint.maxAge and trusts publickey functionary %q: maxAge bounds the RFC 3161 time, not the signing time, and a raw-key signature can be re-timestamped by anyone holding the envelope, so stale evidence can pass; sign keylessly (EnforceTimestampSignerFreshness refuses raw-key signers under maxAge)",
			name, f.PublicKeyID)
	}
}
