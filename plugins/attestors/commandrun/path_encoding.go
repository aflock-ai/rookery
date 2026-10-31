// Copyright 2026 The Rookery Contributors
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

package commandrun

import "github.com/aflock-ai/rookery/attestation/pathenc"

// Lossless path encoding for the trace attestor (issue #164). The wire form,
// its contract and the platform rule are documented in attestation/pathenc,
// which the product attestor also reads recorded paths through; these
// delegate to it so the ptrace and eBPF backends record a path the same way.

// sanitizePath is pathenc.SanitizePath: the attestation string for raw path
// bytes, unchanged when they are valid UTF-8 with no backslash.
func sanitizePath(b []byte) string { return pathenc.SanitizePath(b) }

// unsanitizePath is pathenc.UnsanitizePath, the inverse of sanitizePath.
func unsanitizePath(s string) []byte { return pathenc.UnsanitizePath(s) }

// osPath is the name to hand the kernel for a path a tracer recorded
// (pathenc.OS). Both Linux tracers record sanitizePath's form, so a recorded
// name with an escape in it names nothing on disk until it is unsanitized;
// every other platform's tracer records the raw name.
func osPath(p string) string { return pathenc.OS(p) }

// recordedPath is the recorded form of a raw name the tracer read from the
// kernel itself (a readlink of /proc, a directory walk), so it compares equal
// to the names the trace events carry (pathenc.Recorded).
func recordedPath(raw string) string { return pathenc.Recorded(raw) }
