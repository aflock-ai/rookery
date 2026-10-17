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

package commandrun

import "testing"

func TestESDecodeRejectsNonObjects(t *testing.T) {
	if _, err := decodeESMessage([]byte("Filtering the log data")); err == nil {
		t.Fatal("a banner line decoded as an event")
	}
	m, err := decodeESMessage([]byte(`{"global_seq_num":1,"event":{"exec":{"args":["a"]}}}`))
	if err != nil || m.kind() != "exec" {
		t.Fatalf("m=%+v err=%v", m, err)
	}
	m, err = decodeESMessage([]byte(`{"global_seq_num":2,"event":{"mprotect":{}}}`))
	if err != nil || m.kind() != "" {
		t.Fatalf("unsubscribed event kind %q err %v", m.kind(), err)
	}
}

// The exec event's environment carries every secret the build has; the decoder
// declares no field for it, so it never reaches memory.
func TestESDecodeDropsExecEnvironment(t *testing.T) {
	m, err := decodeESMessage([]byte(`{"event":{"exec":{"args":["a"],"env":["SECRET=do-not-record"]}}}`))
	if err != nil || m.Event.Exec == nil || len(m.Event.Exec.Args) != 1 {
		t.Fatalf("m=%+v err=%v", m, err)
	}
}

// An audit token is a process only if it has a pid; the decoder yields pid 0
// for an absent token, which must not be usable as a key.
func TestESTokenValidity(t *testing.T) {
	m, err := decodeESMessage([]byte(`{"process":{"audit_token":{"pid":42,"pidversion":7}},"event":{"exit":{}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if tok := m.Process.AuditToken.token(); tok != (esToken{PID: 42, Version: 7}) || !tok.valid() {
		t.Errorf("token = %+v", tok)
	}
	m, err = decodeESMessage([]byte(`{"event":{"exit":{}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if m.Process.AuditToken.token().valid() {
		t.Error("an absent audit_token decoded as a valid process")
	}
	// The same pid under another pidversion is another process.
	if (esToken{PID: 42, Version: 7}) == (esToken{PID: 42, Version: 8}) {
		t.Error("tokens differing in pidversion compare equal")
	}
}

// A fresh client's sequence starts at 0. A stream whose first message is
// number 4 lost four before it; without a baseline those four are invisible
// and a client starved from its first event reports no drops at all.
func TestESSequenceBaselineIsZero(t *testing.T) {
	for _, tc := range []struct {
		name         string
		first        uint64
		wantDropped  uint64
		wantGapCount uint64
	}{
		{"starts at zero", 0, 0, 0},
		{"first message is 4", 4, 4, 1},
		{"first message is 1", 1, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := newESSeqTracker()
			g, s := tc.first, tc.first
			if got := tr.observe(&esMessage{GlobalSeqNum: &g, SeqNum: &s}); got != tc.wantDropped {
				t.Errorf("observe returned %d dropped, want %d", got, tc.wantDropped)
			}
			if tr.dropped != tc.wantDropped || tr.gaps != tc.wantGapCount {
				t.Errorf("dropped=%d gaps=%d, want %d and %d", tr.dropped, tr.gaps, tc.wantDropped, tc.wantGapCount)
			}
			// The per-type fallback has the same baseline.
			tr2 := newESSeqTracker()
			if got := tr2.observe(&esMessage{EventType: 10, SeqNum: &s}); got != tc.wantDropped {
				t.Errorf("per-type observe returned %d dropped, want %d", got, tc.wantDropped)
			}
		})
	}
}

// Holes after the first message are counted, a repeat or a restarted counter
// drops nothing and re-baselines, and a stream with no numbers is untracked.
func TestESSequenceGapsRepeatsAndUntracked(t *testing.T) {
	tr := newESSeqTracker()
	for _, n := range []uint64{0, 1, 5, 6, 3, 4, 5, 9} {
		g := n
		tr.observe(&esMessage{GlobalSeqNum: &g})
	}
	// 1->5 loses 3 (2,3,4); 6->3 restarts; 5->9 loses 3 (6,7,8).
	if tr.dropped != 6 || tr.gaps != 2 || !tr.tracked {
		t.Errorf("dropped=%d gaps=%d tracked=%v, want 6, 2, true", tr.dropped, tr.gaps, tr.tracked)
	}
	none := newESSeqTracker()
	none.observe(&esMessage{})
	if none.tracked || none.dropped != 0 {
		t.Errorf("a message with no sequence numbers marked the stream tracked: %+v", none)
	}
}
