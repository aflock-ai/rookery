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

package commandrun

import (
	"fmt"
	"testing"
	"time"
)

// hasWrite answers from an index that follows every append to Writes, made
// by any recorder, and from a fresh one when Writes was replaced by a
// shorter slice.
func TestHasWriteSeesEveryRecordAppendedBetweenCalls(t *testing.T) {
	fo := &FileActivity{}
	a := fileID{dev: 1, ino: 2}
	if hasWrite(fo, "/w/a", a) {
		t.Fatal("empty activity has a write")
	}
	fo.Writes = append(fo.Writes, FileWrite{Path: "/w/a", dev: a.dev, ino: a.ino})
	if !hasWrite(fo, "/w/a", a) {
		t.Fatal("a record appended after the index was built is not found")
	}
	if hasWrite(fo, "/w/a", fileID{dev: 1, ino: 3}) {
		t.Fatal("another file under the same name matched")
	}
	if hasWrite(fo, "/w/b", a) {
		t.Fatal("another name for the same file matched")
	}
	fo.Writes = append(fo.Writes, FileWrite{Path: "/w/b"})
	if !hasWrite(fo, "/w/b", fileID{}) {
		t.Fatal("a record with no identity is not found by its zero key")
	}
	fo.Writes = []FileWrite{{Path: "/w/c"}}
	if hasWrite(fo, "/w/a", a) || !hasWrite(fo, "/w/c", fileID{}) {
		t.Fatal("after Writes was replaced by a shorter slice the index still answers from the old one")
	}
}

// A process with many write records pays no scan per write-intent open: the
// old linear scan made this loop quadratic (a Gradle daemon has a million).
func TestHasWriteIsNotQuadratic(t *testing.T) {
	fo := &FileActivity{}
	const n = 300_000
	start := time.Now()
	for i := 0; i < n; i++ {
		p := fmt.Sprintf("/w/f%d", i)
		if !hasWrite(fo, p, fileID{}) {
			fo.Writes = append(fo.Writes, FileWrite{Path: p})
		}
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("%d write-intent records took %v", n, d)
	}
}
