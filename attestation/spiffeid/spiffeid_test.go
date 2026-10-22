// jade:ring local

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

package spiffeid

import (
	"net/url"
	"testing"
)

// TestLooksLikeNode pins the detector where it now lives: every disguise of
// the node skeleton found in #14691 (case, encoding, dot segments, a "."
// before a node prefix that a later ".." erases) is a node, and a workload or
// agent path that merely contains the word is not.
func TestLooksLikeNode(t *testing.T) {
	const base = "spiffe://platform.example/tenant/3f2a1b4c-5d6e-4f70-8a9b-0c1d2e3f4a5b/"
	const n = "3899be69-d857-54c8-b425-a73f8e79b34e"
	for _, in := range []string{
		base + "node/" + n,
		base + "NODE/" + n,
		base + "nod%65/" + n,
		base + "nod%2565/" + n,
		base + "./node/" + n,
		base + "node/" + n + "/../../agent/" + n,
		base + "./node/" + n + "/../../agent/" + n,
		base + "%2E/node/" + n + "/%2E%2E/%2E%2E/agent/" + n,
		"spiffe://platform.example/node/" + n,
	} {
		u, err := url.Parse(in)
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if !LooksLikeNode(u) {
			t.Errorf("LooksLikeNode(%q) = false", in)
		}
	}
	for _, in := range []string{
		base + "agent/" + n,
		base + "workload/github/nodejs%2Fnode",
		base + "workload/node",
		"spiffe://platform.example/nodes/x",
		// #14748 round 1: only a spiffe URI can be a node.
		"https://github.com/node/repo/.github/workflows/build.yml@refs/heads/main",
		"https://platform.example/tenant/3f2a1b4c-5d6e-4f70-8a9b-0c1d2e3f4a5b/node/" + n,
		"urn:node:" + n,
		"/node/" + n,
	} {
		u, _ := url.Parse(in)
		if LooksLikeNode(u) {
			t.Errorf("LooksLikeNode(%q) = true", in)
		}
	}
	if LooksLikeNode(nil) {
		t.Error("LooksLikeNode(nil) = true")
	}
}
