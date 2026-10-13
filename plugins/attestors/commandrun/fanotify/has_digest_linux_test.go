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

//go:build linux

package fanotify

import "testing"

// The eBPF hasher pool asks this per open, so it must be a map lookup under
// the digest lock, never the whole-map copy Digests() makes.
func TestHasDigest(t *testing.T) {
	h := &Handler{digests: map[string][32]byte{"/usr/include/stdio.h": {1}}}
	if !h.HasDigest("/usr/include/stdio.h") {
		t.Fatal("a path fanotify hashed is reported absent")
	}
	if h.HasDigest("/usr/include/stdlib.h") {
		t.Fatal("a path fanotify never saw is reported present")
	}
	var none *Handler
	if none.HasDigest("/usr/include/stdio.h") {
		t.Fatal("a nil handler claims a digest")
	}
}
