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

//go:build js

package phasetrace

// js/wasm builds (the browser bundle) carry no phase trace: the bundle size is
// ratcheted and a measurement aid for the verifier process has no place in it.

// Capture is a no-op in a js build.
func Capture(bool) (func() string, func()) { return func() string { return "" }, func() {} }

// Enabled is false in a js build.
func Enabled() bool { return false }

// Count is 0 in a js build.
func Count(string) int { return 0 }

// Mark prints nothing in a js build.
func Mark(string, ...any) {}

// Begin returns a no-op in a js build.
func Begin(string, ...any) func() { return noop }

func noop() {}

func noopEnd(string) {}

// Span returns a no-op in a js build.
func Span(string, string) func(string) { return noopEnd }
