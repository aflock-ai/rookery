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
	"encoding/json"
	"os"
	"slices"
	"testing"
)

// unhashedReasonsGolden is the unhashed-open reasons this writer produces,
// with the qualifier and base a verifier must read out of each. A verifier
// outside this module (judge pushpolicy unreadopen_test.go) parses the same
// file, so a change to the reason's grammar here fails one side or the other.
const unhashedReasonsGolden = "testdata/unhashed-reasons.json"

type unhashedReasonCase struct {
	Reason    string `json:"reason"`
	Qualifier string `json:"qualifier"`
	Base      string `json:"base"`
}

// writtenUnhashedReasons builds the path-replaced reasons of the lld a.out
// opens in train-ebpf-6d (TRAINING SET, kernel 6.8) with the writer's own
// code: pathReplacedReason for both of its file-naming forms, then
// markBuildWrittenOpens for the born ledger's qualifier.
func writtenUnhashedReasons() []unhashedReasonCase {
	const path = "/tmp/go-link-2351070507/a.out"
	other := ProcessInfo{ // another inode under the name
		digestFrom: map[string]fileID{path: {dev: 64769, ino: 282481}},
		openOrder:  map[string][]openOrder{path: {{read: true, id: fileID{dev: 64769, ino: 282478}}}},
	}
	reused := ProcessInfo{ // the same inode number, another generation
		digestFrom: map[string]fileID{path: {dev: 64769, ino: 281639}},
		openOrder:  map[string][]openOrder{path: {{read: true, id: fileID{dev: 64769, ino: 281639, gen: 325732149}}}},
	}
	out := make([]unhashedReasonCase, 0, 4)
	for _, r := range []string{other.pathReplacedReason(path, false, false, nil), reused.pathReplacedReason(path, false, true, nil)} {
		out = append(out, unhashedReasonCase{Reason: r, Base: reasonPathReplaced})
		p := []ProcessInfo{{UnhashedOpens: []UnhashedOpen{{Path: path, Reason: r, writer: writerSnapshot{credited: true}}}}}
		markBuildWrittenOpens(p)
		out = append(out, unhashedReasonCase{Reason: p[0].UnhashedOpens[0].Reason, Qualifier: reasonBuildWritten, Base: reasonPathReplaced})
	}
	return out
}

// The golden file is what this writer writes, so the verifier's contract
// test reads real reasons, not a copy that drifted.
func TestUnhashedReasonsGoldenIsWhatTheWriterWrites(t *testing.T) {
	raw, err := os.ReadFile(unhashedReasonsGolden)
	if err != nil {
		t.Fatal(err)
	}
	var golden []unhashedReasonCase
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatal(err)
	}
	got := writtenUnhashedReasons()
	if !slices.Equal(got, golden) {
		want, _ := json.MarshalIndent(got, "", " ")
		t.Fatalf("%s is not what the writer writes; if the grammar changed on purpose, change judge pushpolicy's parser (unreadopen.go reasonParts) with it, then write:\n%s", unhashedReasonsGolden, want)
	}
}
