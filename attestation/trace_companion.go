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

package attestation

// A command-run trace companion (docs/design/planned/command-run-trace-sidecar.md)
// is written by the commandrun attestor and read back by `cilock verify`, the
// policyverify attestor and the Archivista source. They live in different
// modules, so the identity and the ceiling live here, where all of them already
// import, and every one reads the same numbers (#13551).
const (
	// TraceCompanionType is the companion envelope's predicate URI.
	TraceCompanionType = "https://aflock.ai/attestations/command-run-trace/v0.1"
	// TraceCompanionTypeV02 is the coalesced companion: one write record per
	// process and file (docs/design/planned/trace-overhead-accounting.md).
	TraceCompanionTypeV02 = "https://aflock.ai/attestations/command-run-trace/v0.2"
	// TraceCompanionSubject names the companion's one subject, whose sha256 is
	// the digest of the predicate bytes.
	TraceCompanionSubject = "command-run-trace"

	// MaxTraceCompanionBytes is the one ceiling on a companion predicate: the
	// producer refuses to sign a larger one and every verifier refuses to read
	// one. It is the largest round size whose envelope
	// (MaxTraceCompanionEnvelopeBytes) still fits the Archivista client's
	// 512 MiB download cap, so the producer cannot sign a companion that no
	// verifier is able to fetch. The platform's own ingest cap may be lower;
	// an upload over it is refused when the run uploads, not at verify.
	MaxTraceCompanionBytes = 383 << 20

	// MaxTraceCompanionEnvelopeBytes carries MaxTraceCompanionBytes through
	// in-toto framing (4 KiB), base64 expansion, and DSSE signature and
	// certificate slack (1 MiB): the wire bound on fetching one companion.
	MaxTraceCompanionEnvelopeBytes int64 = ((MaxTraceCompanionBytes + 4096 + 2) / 3 * 4) + (1 << 20)
)

// TraceCompanionTypes are the companion types a verifier reads. A lookup asks
// for all of them: which one a skeleton names is checked when the trace is
// hydrated, against the body's own version.
var TraceCompanionTypes = []string{TraceCompanionType, TraceCompanionTypeV02}

// IsTraceCompanionType reports whether t is a companion type a verifier reads.
func IsTraceCompanionType(t string) bool {
	return t == TraceCompanionType || t == TraceCompanionTypeV02
}
