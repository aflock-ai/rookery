// jade:ring local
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

//go:build !windows

package testcache

import (
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/readset"
)

// A test binary built under a random temp dir is keyed by its content under a
// stable name: the same bytes at another path share a key, other bytes do not.
func TestAliasKeysABinaryByContentNotPath(t *testing.T) {
	key := func(content string) string {
		dir := t.TempDir()
		bin := filepath.Join(dir, "jade-ring-shard-"+t.Name()+content, "unit.test")
		write(t, bin, content)
		s := spec(dir)
		s.Alias = map[string]string{filepath.Dir(bin): "$BIN"}
		rs := readset.Build(readset.RecorderSeccompNotify, readset.TrustCacheKey, []readset.Observation{{Kind: "exec", Syscall: "execve", Path: bin}}, nil)
		m, r, _ := s.Build(rs)
		if len(r) != 0 {
			t.Fatal(r)
		}
		if mm := s.Verify(m); len(mm) != 0 {
			t.Fatalf("an alias does not resolve back: %v", mm)
		}
		return Key("p", m)
	}
	a, b, c := key("one"), key("one"), key("two")
	if a != b || a == c {
		t.Fatalf("same bytes: %v, other bytes: %v", a == b, a == c)
	}
}

// Nested aliases (a test binary built under the ring's run root) name a path by
// the deeper one, whatever order the map yields.
func TestDeeperAliasWinsWhenTwoHoldAPath(t *testing.T) {
	s := spec(t.TempDir())
	s.Alias = map[string]string{"/r/jr-1": "$RINGTMP", "/r/jr-1/jade-ring-shard-9": "$BIN"}
	for i := 0; i < 50; i++ { // map order is random: repeat
		if got := s.norm("/r/jr-1/jade-ring-shard-9/unit.test"); got != "$BIN/unit.test" {
			t.Fatalf("norm = %s", got)
		}
	}
	if got := s.norm("/r/jr-1"); got != "$RINGTMP" {
		t.Fatalf("norm of the root = %s", got)
	}
}
