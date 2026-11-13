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

// TraceViewer is implemented by a TraceHydrator that can produce the
// policy-visible bytes of its hydrated run (json.Marshal of what HydrateTrace
// returns) without holding the trace as typed structs. The verifier uses it to
// evaluate a policy that reads one claim of an 89 MB command-run without
// decoding the trace twice more into generic trees and OPA terms
// (docs/design/planned/verifier-memory-architecture.md, workstream 2a).
//
// Contract, held by a differential test in the implementing package:
//   - HydratedType is exactly the Type() of the attestor HydrateTrace returns;
//   - HydrateTraceView(body) returns json.Marshal(HydrateTrace(body)) byte for
//     byte, or the error HydrateTrace returns (a refusal is the typed path's
//     own, never the viewer's);
//   - it is deterministic: the verifier may call it again for the same body and
//     expects the same bytes.
type TraceViewer interface {
	HydratedType() string
	HydrateTraceView(predicate []byte) ([]byte, error)
}
