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
	"strings"
	"testing"
)

// lld's unlinkAsync, as the eBPF tracer records it: one read-intent open of
// the previous probe's a.out, which the process's digest of the name (taken
// of lld's own output, renamed over it) does not stand for.
func unlinkAsyncProcess(opens ...openOrder) ProcessInfo {
	const path = "/tmp/go-link-1/a.out"
	return ProcessInfo{
		ProcessID: 4733,
		openOrder: map[string][]openOrder{path: opens},
		UnhashedOpens: []UnhashedOpen{{Path: path,
			Reason: reasonPathReplaced + ": this process opened dev 64769 ino 282478 under this name; the digest is of dev 64769 ino 282481"}},
	}
}

var aoutOld = fileID{dev: 64769, ino: 282478, gen: 7}

func releasedUnread(o openOrder) unreadRelease { return unreadRelease{tid: o.tid, ts: o.ts, id: o.id} }

func TestUnreadMarksAPathReplacedOpenReleasedUnread(t *testing.T) {
	open := openOrder{ts: 100, tid: 4740, read: true, id: aoutOld}
	other := openOrder{ts: 200, tid: 4740, read: true, id: aoutOld}
	write := openOrder{ts: 300, tid: 4740, write: true, id: fileID{dev: 64769, ino: 282481, gen: 9}}
	for _, c := range []struct {
		name     string
		opens    []openOrder
		released []unreadRelease
		want     bool
	}{
		{"the one read open released unread", []openOrder{open}, []unreadRelease{releasedUnread(open)}, true},
		{"a write-only open beside it needs no release", []openOrder{open, write}, []unreadRelease{releasedUnread(open)}, true},
		{"no release: the open was read, mapped or never closed", []openOrder{open}, nil, false},
		{"a second read open of the name was read", []openOrder{open, other}, []unreadRelease{releasedUnread(open)}, false},
		{"both read opens released unread", []openOrder{open, other}, []unreadRelease{releasedUnread(open), releasedUnread(other)}, true},
		{"the release names another thread", []openOrder{open}, []unreadRelease{{tid: 4741, ts: 100, id: aoutOld}}, false},
		{"the release names another open time", []openOrder{open}, []unreadRelease{{tid: 4740, ts: 101, id: aoutOld}}, false},
		{"the release names another generation", []openOrder{open}, []unreadRelease{{tid: 4740, ts: 100, id: fileID{dev: 64769, ino: 282478, gen: 8}}}, false},
		{"an open whose file is unknown", []openOrder{{ts: 100, tid: 4740, read: true}}, []unreadRelease{{tid: 4740, ts: 100}}, false},
		{"no read open at all", []openOrder{write}, []unreadRelease{releasedUnread(write)}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			procs := []ProcessInfo{unlinkAsyncProcess(c.opens...)}
			set := map[unreadRelease]bool{}
			for _, r := range c.released {
				set[r] = true
			}
			markUnreadOpens(procs, set)
			if got := procs[0].UnhashedOpens[0].Unread; got != c.want {
				t.Fatalf("Unread = %v, want %v", got, c.want)
			}
		})
	}
}

// Only a path-replaced open carries the evidence: any other unhashed open
// (hash failed, unknown filesystem) is about bytes the process may have read
// through a file the trace has no digest of, which no release can speak to.
func TestUnreadIsOnlyForPathReplacedOpens(t *testing.T) {
	open := openOrder{ts: 100, tid: 4740, read: true, id: aoutOld}
	p := unlinkAsyncProcess(open)
	p.UnhashedOpens[0].Reason = "hash failed: EACCES"
	procs := []ProcessInfo{p}
	markUnreadOpens(procs, map[unreadRelease]bool{releasedUnread(open): true})
	if procs[0].UnhashedOpens[0].Unread {
		t.Fatal("a hash-failed open was marked unread")
	}
}

// The field travels in the v0.2 record, and only when set.
func TestUnreadRoundTripsThroughV02(t *testing.T) {
	in := []UnhashedOpen{
		{Path: "/tmp/go-link-1/a.out", Reason: reasonPathReplaced + ": x", Unread: true},
		{Path: "/tmp/b", Reason: reasonPathReplaced + ": y"},
	}
	pred := &V02Predicate{}
	wire := newV02Interner(pred).unhashedOpens(in)
	raw, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(raw), `"unread":true`); n != 1 {
		t.Fatalf("the wire carries %d unread fields, want 1: %s", n, raw)
	}
	if strings.Contains(string(raw), `"unread":false`) {
		t.Fatalf("an unset unread is on the wire: %s", raw)
	}
	back := v02Deinterner{p: pred}.unhashedOpens(wire)
	if !back[0].Unread || back[1].Unread {
		t.Fatalf("round trip lost the field: %+v", back)
	}
}
