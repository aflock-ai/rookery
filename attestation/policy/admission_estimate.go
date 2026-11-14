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

import "math"

// Peak memory of one verification per byte of evidence, for a caller that must
// reserve before it has loaded anything (judge-api's verify gate sizes a verify
// from the envelope sizes it knows up front). Measured on the Adobe-shaped twin,
// a model of Adobe and one policy shape (docs/design/planned/verifier-admission.md):
//
//	eager (the OPA AST of the cross-step input is built): peak RSS 3,555 MiB for
//	  55.5 MiB of trace under a 4 GiB cgroup, about 64 per byte. That peak is paced
//	  by the soft limit, so a larger evidence set pays more, not the same; live
//	  heap at the peak was 44 per byte.
//	lazy (CILOCK_PAGEFAULT_INPUT, typed hydration, no AST): peak RSS 1,235 to 1,368
//	  MiB for 55.3 MiB, and 2,235 to 2,263 MiB for 94.8 MiB (bench, same twin),
//	  about 22 to 25 per byte.
//
// A factor taken from one shape is wrong by several times on another (a trace
// with few events and many files, a policy that reads one field). Treat the
// result as an accounting weight, not a promise, and prefer the in-process
// estimateASTBytes, which counts the actual input, wherever the value exists.
const (
	EagerPeakBytesPerEvidenceByte = 64
	LazyPeakBytesPerEvidenceByte  = 25
)

// EstimateVerifyPeakBytes is the heap one verification is expected to need for
// evidenceBytes of evidence: the conservative eager figure when lazy is false.
// It saturates instead of wrapping, so an enormous input reads as enormous.
func EstimateVerifyPeakBytes(evidenceBytes uint64, lazy bool) uint64 {
	factor := uint64(EagerPeakBytesPerEvidenceByte)
	if lazy {
		factor = LazyPeakBytesPerEvidenceByte
	}
	if evidenceBytes > math.MaxUint64/factor {
		return math.MaxUint64
	}
	return evidenceBytes * factor
}
