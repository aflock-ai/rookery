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

package ebpf

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The kernel names a mutation's object by walking it (#13623), and every
// review round of #14141 found the same defect in a new place: kernel state
// read outside one consistent view (a dentry's name and parent, a mount's
// parent and mount point, the caller's root, a rename's two roots). The
// invariant that closes the class: one kname_snap per mutation takes the
// root and the sequences, every walk takes that snapshot, and one
// kname_holds after the last walk decides whether any KNAME bit is set. This
// ratchet reads the C source and fails when any of that is bypassed.

var (
	cFuncStart    = regexp.MustCompile(`^(?:int BPF_PROG\((\w+)|int BPF_KPROBE\((\w+)|int BPF_KRETPROBE\((\w+)|([a-z_][a-z0-9_]*)\()`)
	rootOrSeqRead = regexp.MustCompile(`BPF_CORE_READ\(\s*(?:task\s*,\s*fs|(?:\([^)]*\)\s*)?fs)\b|root\.dentry|root\.mnt|kname_mount_seq\(`)
	knameCall     = func(name string) *regexp.Regexp { return regexp.MustCompile(`\b` + name + `\(`) }
)

type cLine struct {
	fn   string
	n    int
	code string
}

// cFunctions maps each line of code (comments stripped) to the top-level
// function it is in, for this file's style: a definition's name starts a
// line at column 0 and its body ends at a lone "}".
func cFunctions(t *testing.T) []cLine {
	t.Helper()
	src, err := os.ReadFile("bpf/openat_kprobe.bpf.c")
	if err != nil {
		t.Fatalf("read BPF source: %v", err)
	}
	var out []cLine
	fn := ""
	for i, line := range strings.Split(string(src), "\n") {
		if m := cFuncStart.FindStringSubmatch(line); m != nil {
			for _, g := range m[1:] {
				if g != "" {
					fn = g
				}
			}
		}
		code := strings.TrimSpace(strings.SplitN(line, "//", 2)[0])
		if code != "" {
			out = append(out, cLine{fn: fn, n: i + 1, code: code})
		}
		if line == "}" {
			fn = ""
		}
	}
	return out
}

func TestEveryKernelNameWalkReadsOneSnapshotCheckedOnce(t *testing.T) {
	lines := cFunctions(t)
	in := func(fn string) []cLine {
		var r []cLine
		for _, l := range lines {
			if l.fn == fn {
				r = append(r, l)
			}
		}
		return r
	}
	firstLine := func(ls []cLine, re *regexp.Regexp) int {
		for _, l := range ls {
			if re.MatchString(l.code) {
				return l.n
			}
		}
		return 0
	}
	lastLine := func(ls []cLine, re *regexp.Regexp) int {
		n := 0
		for _, l := range ls {
			if re.MatchString(l.code) {
				n = l.n
			}
		}
		return n
	}

	// The root, fs->seq and mount_lock are read only to take the snapshot
	// and to check it.
	for _, l := range lines {
		if rootOrSeqRead.MatchString(l.code) && l.fn != "kname_snap" && l.fn != "kname_holds" && l.fn != "kname_mount_seq" {
			t.Errorf("line %d (%s): reads the root or a sequence outside kname_snap/kname_holds: %s", l.n, l.fn, l.code)
		}
	}
	// A dentry's d_seq and a mount's parent and mount point are read by the
	// walk once, to record them, and re-read only by kname_holds: a walk that
	// validated its own steps would let a rename's two walks each be true at
	// a different moment (review round 5 of #14141). The step count is reset
	// only by the snapshot, so the records of every walk reach the check.
	stepRead := regexp.MustCompile(`d_seq\.seqcount\.sequence|mnt_mountpoint\)|mnt_parent\)`)
	walkReads := 0
	for _, l := range lines {
		if !stepRead.MatchString(l.code) {
			continue
		}
		switch l.fn {
		case "kname_walk":
			walkReads++
		case "kname_holds":
		default:
			t.Errorf("line %d (%s): reads a walk step outside kname_walk/kname_holds: %s", l.n, l.fn, l.code)
		}
	}
	if walkReads != 3 {
		t.Errorf("kname_walk reads d_seq, mnt_parent and mnt_mountpoint %d times, want once each (3): a second read is a validation that belongs in kname_holds", walkReads)
	}
	resetSteps := regexp.MustCompile(`KV\(s->n\)\s*=\s*0\b`)
	for _, l := range lines {
		if resetSteps.MatchString(l.code) && l.fn != "kname_snap" {
			t.Errorf("line %d (%s): resets the step records outside kname_snap: %s", l.n, l.fn, l.code)
		}
	}
	// Each of these is called only where the invariant allows.
	allowed := map[string]string{"kname_walk": "kname_record", "kname_snap": "kname_record", "kname_holds": "kname_record"}
	for callee, caller := range allowed {
		re := knameCall(callee)
		calls := 0
		for _, l := range lines {
			if l.fn == callee || !re.MatchString(l.code) {
				continue
			}
			calls++
			if l.fn != caller {
				t.Errorf("line %d (%s): calls %s; only %s may", l.n, l.fn, callee, caller)
			}
		}
		if calls == 0 {
			t.Errorf("%s is never called: the ratchet no longer sees the walk", callee)
		}
	}
	// Every walk takes the snapshot.
	if sig := firstLine(in("kname_walk"), regexp.MustCompile(`^kname_walk\(struct kname_scratch \*s,`)); sig == 0 {
		t.Error("kname_walk does not take the snapshot (struct kname_scratch *s) as its first argument")
	}
	// In kname_record: snapshot first, every walk, then one check, and the
	// KNAME bits are set only after it.
	rec := in("kname_record")
	snap, holds := firstLine(rec, knameCall("kname_snap")), firstLine(rec, knameCall("kname_holds"))
	firstWalk, lastWalk := firstLine(rec, knameCall("kname_walk")), lastLine(rec, knameCall("kname_walk"))
	setBits := regexp.MustCompile(`->kname\s*\|=`)
	if snap == 0 || holds == 0 || !(snap < firstWalk && lastWalk < holds) {
		t.Errorf("kname_record must snapshot (line %d) before its first walk (%d) and check once (%d) after its last walk (%d)", snap, firstWalk, holds, lastWalk)
	}
	if n := lastLine(rec, knameCall("kname_holds")); n != holds {
		t.Errorf("kname_record checks the snapshot more than once (lines %d and %d)", holds, n)
	}
	for _, l := range lines {
		if setBits.MatchString(l.code) && (l.fn != "kname_record" || l.n < holds) {
			t.Errorf("line %d (%s): sets a KNAME bit outside kname_record's checked tail: %s", l.n, l.fn, l.code)
		}
	}
	// arm64 has no reader barrier available here, so the snapshot must refuse
	// there before it reads anything (review round 6 of #14141).
	snapBody := in("kname_snap")
	// snapBody[0] is the name line and [1] the opening brace.
	if len(snapBody) < 4 || snapBody[2].code != "#if defined(__TARGET_ARCH_arm64)" || snapBody[3].code != "return NULL;" {
		t.Error("kname_snap must start with an arm64 guard that returns NULL: seqcount checks without a load barrier prove nothing there")
	}
	if firstWalk == lastWalk {
		t.Error("kname_record walks only once: a rename's two names must share the snapshot")
	}
}
