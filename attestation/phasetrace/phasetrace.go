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

// Package phasetrace is the verifier's measurement aid: with
// CILOCK_PAGEFAULT_DEBUG=phases it prints one stderr line per stage (wall time
// since the previous line, heap objects, live heap after a forced collection,
// RSS), and with the variable unset it does nothing and allocates nothing.
//
// The implementation is attestation/internal/phasetrace, shared inside this
// module. The cilock CLI is a separate module and cannot import an internal
// package, so this package re-exports the two functions it needs and nothing
// else. A phase run forces a collection per line: it attributes memory and wall
// to stages and is never a peak or speed figure.
package phasetrace

import impl "github.com/aflock-ai/rookery/attestation/internal/phasetrace"

// Span marks the start of a stage and returns the function that marks its end;
// the end takes a detail known only then. Off, it returns a shared no-op and
// allocates nothing.
func Span(label, detail string) func(endDetail string) { return impl.Span(label, detail) }

// Capture routes the lines to the returned function with the trace set to
// enabled, and returns the restore function. For tests only.
func Capture(enabled bool) (lines func() string, restore func()) { return impl.Capture(enabled) }
