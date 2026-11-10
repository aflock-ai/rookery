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

// jade:ring local

package attestation

import "testing"

// CARGO_TARGET_DIR moves cargo's whole target directory, and the binaries
// cargo build ships sit in it: <dir>/release/<name>. Classing the whole
// tree as cache dropped every binary of `CARGO_TARGET_DIR=/x cargo build
// --release` from the products. Only cargo's own state under it is cache,
// as for an in-tree target/ (north star #18055).
func TestCargoTargetDirKeepsTheBinariesCargoShips(t *testing.T) {
	stubCacheEnv(t, map[string]string{"CARGO_TARGET_DIR": "/x/target"})
	m := workdirMatcher(t, CachePatternOptions{}, "/src")
	for _, p := range []string{
		"/x/target/release/app",
		"/x/target/debug/app",
		"/x/target/release/libapp.so",
		"/x/target/aarch64-unknown-linux-gnu/release/app",
		"/x/target/release/examples/demo",
	} {
		if m.Matches(p) {
			t.Errorf("%s: a binary cargo ships is cache", p)
		}
	}
	for _, p := range []string{
		"/x/target/release/deps/app-0f1e2d3c4b5a6978",
		"/x/target/release/build/serde-1a2b/out/private.rs",
		"/x/target/release/.fingerprint/app-1a2b/bin-app",
		"/x/target/debug/incremental/app-3c4d/s-abc/dep-graph.bin",
		"/x/target/aarch64-unknown-linux-gnu/release/deps/app-0f1e",
		"/x/target/.rustc_info.json",
		"/x/target/CACHEDIR.TAG",
	} {
		if !m.Matches(p) {
			t.Errorf("%s: cargo's own state is not cache", p)
		}
	}
}
