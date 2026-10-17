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
	"crypto"
	"fmt"
	"strings"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// ErrRejectedBeforeDependenciesWithdrawn is the reason a collection was
// rejected in the final attestationsFrom round, kept together with the
// different reasons it was rejected for in earlier rounds, while the records of
// the steps it reads were still in its Rego context (#13583).
//
// Rounds only ever shrink that context, so an earlier round judged the
// collection against more evidence. The usual case is a push whose Rego
// compares the image with the build record: with only the image digest, the
// build is reached through the push's own materials, the push denies a tamper,
// the build is then dropped as an orphan because its only consumer failed, and
// the last round sees no build at all. Its "no build record" reason is true but
// says nothing about the tamper, which is what the earlier round found.
//
// The verdict is unchanged: only rejected collections carry this, and
// rejections never count toward a pass.
type ErrRejectedBeforeDependenciesWithdrawn struct {
	// WithDependencies are the earlier rounds' reasons, earliest first, each
	// distinct and different from Final.
	WithDependencies []error
	// Final is the reason from the round the verify converged on.
	Final error
}

func (e ErrRejectedBeforeDependenciesWithdrawn) Error() string {
	parts := make([]string, 0, len(e.WithDependencies))
	for _, r := range e.WithDependencies {
		parts = append(parts, r.Error())
	}
	return fmt.Sprintf("%s\n(judged with the records it reads from other steps through attestationsFrom; those records did not "+
		"survive this verify, for example a producer that no passed consumer accepts, and without them: %v)", strings.Join(parts, "\n"), e.Final)
}

// Unwrap lists the earlier reasons first, so DenyReasons reports the deny
// found with the producer's record ahead of the final round's.
func (e ErrRejectedBeforeDependenciesWithdrawn) Unwrap() []error {
	return append(append([]error(nil), e.WithDependencies...), e.Final)
}

// rejectionHistory records, per step and rejected collection, the distinct
// reasons of the attestationsFrom rounds before the one a verify converges on.
type rejectionHistory map[string]map[string][]error

// rejectionIdentity names a rejected collection across rounds. Rejected
// collections are compacted (compactRejected) to their reference and payload
// digests, so those are what identify one; the payload digest keeps two
// sources' equal references apart.
func rejectionIdentity(rc RejectedCollection) string {
	return rc.Collection.Reference + "\x00" + rc.Collection.PayloadDigests[cryptoutil.DigestValue{Hash: crypto.SHA256}]
}

func (h rejectionHistory) record(results map[string]StepResult) {
	for step, res := range results {
		for _, rc := range res.Rejected {
			if rc.Reason == nil {
				continue
			}
			if h[step] == nil {
				h[step] = map[string][]error{}
			}
			id := rejectionIdentity(rc)
			if !containsReason(h[step][id], rc.Reason.Error()) {
				h[step][id] = append(h[step][id], rc.Reason)
			}
		}
	}
}

// annotate wraps each final rejection whose collection was rejected for a
// different reason in an earlier round. Collections that passed, or whose
// reason never changed, are left exactly as they are.
func (h rejectionHistory) annotate(results map[string]StepResult) {
	for step, res := range results {
		byID := h[step]
		if len(byID) == 0 {
			continue
		}
		for i, rc := range res.Rejected {
			if rc.Reason == nil {
				continue
			}
			final := rc.Reason.Error()
			var earlier []error
			for _, e := range byID[rejectionIdentity(rc)] {
				if e.Error() != final {
					earlier = append(earlier, e)
				}
			}
			if len(earlier) > 0 {
				res.Rejected[i].Reason = ErrRejectedBeforeDependenciesWithdrawn{WithDependencies: earlier, Final: rc.Reason}
			}
		}
	}
}

func containsReason(errs []error, msg string) bool {
	for _, e := range errs {
		if e.Error() == msg {
			return true
		}
	}
	return false
}
