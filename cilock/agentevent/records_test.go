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

package agentevent

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadRecordsReturnsTheBytesTheLeavesCommitTo(t *testing.T) {
	salt := []byte(strings.Repeat("s", 32))
	long := "{\"x\":\"" + strings.Repeat("y", 200<<10) + "\"}"
	lines := []string{`{"a":1}`, long, ``, `{"c":3}`}
	path := filepath.Join(t.TempDir(), "t.jsonl")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n{\"partial\""), 0o600); err != nil {
		t.Fatal(err)
	}
	leaves, _, err := ReadLeaves(path, salt)
	if err != nil || len(leaves) != 4 {
		t.Fatalf("leaves %d, %v", len(leaves), err)
	}
	for from := range 4 {
		for to := from; to <= 4; to++ {
			got, err := ReadRecords(path, salt, leaves, uint64(from), uint64(to)) //nolint:gosec // test sizes
			if err != nil {
				t.Fatalf("[%d, %d): %v", from, to, err)
			}
			if len(got) != to-from {
				t.Fatalf("[%d, %d): %d records", from, to, len(got))
			}
			for i, r := range got {
				if string(r) != lines[from+i] {
					t.Fatalf("record %d differs", from+i)
				}
			}
		}
	}
	if _, err := ReadRecords(path, salt, leaves, 2, 5); err == nil {
		t.Fatal("a range past the log was read")
	}
}

func TestReadRecordsRefusesARewrittenTranscript(t *testing.T) {
	salt := []byte(strings.Repeat("s", 32))
	path := filepath.Join(t.TempDir(), "t.jsonl")
	if err := os.WriteFile(path, []byte("{\"a\":1}\n{\"b\":2}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	leaves, _, err := ReadLeaves(path, salt)
	if err != nil {
		t.Fatal(err)
	}
	for name, now := range map[string]string{
		"a line changed": "{\"a\":1}\n{\"b\":3}\n",
		"truncated":      "{\"a\":1}\n",
		"unterminated":   "{\"a\":1}\n{\"b\":2}",
	} {
		if err := os.WriteFile(path, []byte(now), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadRecords(path, salt, leaves, 0, 2); !errors.Is(err, ErrRecordsChanged) {
			t.Fatalf("%s: %v, want ErrRecordsChanged", name, err)
		}
	}
}

// TestReadRecordsAtReadsOnlyTheRangeFromItsOffset: from the offset a head of
// size from covers, ReadRecordsAt returns what ReadRecords does and the
// offset after the range, which at the end of the log is the sync's offset;
// an offset that is not a record's start is refused, never read as records.
func TestReadRecordsAtReadsOnlyTheRangeFromItsOffset(t *testing.T) {
	salt := []byte(strings.Repeat("s", 32))
	long := "{\"x\":\"" + strings.Repeat("y", 200<<10) + "\"}"
	lines := []string{`{"a":1}`, long, ``, `{"c":3}`}
	path := filepath.Join(t.TempDir(), "t.jsonl")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n{\"partial\""), 0o600); err != nil {
		t.Fatal(err)
	}
	leaves, end, err := ReadLeaves(path, salt)
	if err != nil || len(leaves) != 4 {
		t.Fatalf("leaves %d, %v", len(leaves), err)
	}
	starts := make([]int64, 1, 1+len(lines))
	for _, l := range lines {
		starts = append(starts, starts[len(starts)-1]+int64(len(l))+1)
	}
	if starts[4] != end {
		t.Fatalf("the test's offsets end at %d, the sync's at %d", starts[4], end)
	}
	for from := range 4 {
		for to := from; to <= 4; to++ {
			got, after, err := ReadRecordsAt(path, salt, leaves, uint64(from), uint64(to), starts[from]) //nolint:gosec // test sizes
			if err != nil {
				t.Fatalf("[%d, %d): %v", from, to, err)
			}
			want, _ := ReadRecords(path, salt, leaves, uint64(from), uint64(to)) //nolint:gosec // test sizes
			if len(got) != len(want) || after != starts[to] {
				t.Fatalf("[%d, %d): %d records ending at %d, want %d ending at %d", from, to, len(got), after, len(want), starts[to])
			}
			for i := range got {
				if string(got[i]) != string(want[i]) {
					t.Fatalf("record %d differs", from+i)
				}
			}
		}
	}
	for _, off := range []int64{1, starts[1] + 1, starts[2]} {
		if _, _, err := ReadRecordsAt(path, salt, leaves, 1, 4, off); !errors.Is(err, ErrRecordsChanged) {
			t.Errorf("records [1, 4) read from byte %d: %v, want ErrRecordsChanged", off, err)
		}
	}
	if _, _, err := ReadRecordsAt(path, salt, leaves, 1, 2, -1); err == nil {
		t.Error("a negative offset was read")
	}
}
