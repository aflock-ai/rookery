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
	"context"
	"fmt"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/evidenceseal"
)

// PolicySignerDecision decides the policy envelope's own signers under c, as
// a step's are (#25825): past its cutoff a signer counts only on a pinned
// record made before the cutoff over the exact bytes the policy was read from
// (c.PolicyStored). It returns nil for an admitted signer, an error wrapping
// ErrAlgorithmRefused for a refused one, and one wrapping ErrCountersignUnread
// (no verdict) when the refusal rests on records that could not be read. The
// records are read at most once, at the first decision's time.
func (c AlgorithmCutoff) PolicySignerDecision() func(context.Context, cryptoutil.Verifier) error {
	ac := &algorithmCutoff{cutoffState: &cutoffState{AlgorithmCutoff: c, reads: map[evidenceseal.Gitoid]*recordRead{}}}
	return func(ctx context.Context, v cryptoutil.Verifier) error {
		reason, readErr := ac.decide(ctx, v, c.PolicyStored)
		if reason == "" {
			return nil
		}
		if readErr != nil {
			return fmt.Errorf("%w: %w: policy %s (countersign records could not be read: %v)", ErrCountersignUnread, ErrAlgorithmRefused, reason, readErr)
		}
		return fmt.Errorf("%w: policy %s", ErrAlgorithmRefused, reason)
	}
}
