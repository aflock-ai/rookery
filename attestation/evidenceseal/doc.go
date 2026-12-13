// Copyright 2026 The Witness Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package evidenceseal reads and verifies the two records that carry stored
// evidence past the retirement of the algorithm that signed it: a seal (a
// signed, externally timestamped Merkle root over envelope gitoids, with an
// inclusion proof per envelope) and a countersign record (one non-P-256
// signature over one envelope's exact bytes and its recorded created_at).
//
// Verification needs no database and no network: an offline verifier holds
// the envelope bytes, the record, and a pinned key. The signing algorithm is
// taken from that key, never from the record. Building and signing live here
// too, with a PEM-file signer for tests and drills; a KMS signer and the job
// that countersigns a store sit with the service that owns the keys.
package evidenceseal
