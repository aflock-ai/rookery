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
		case "kname_walk_step":
			walkReads++
		case "kname_holds":
		default:
			t.Errorf("line %d (%s): reads a walk step outside kname_walk/kname_holds: %s", l.n, l.fn, l.code)
		}
	}
	if walkReads != 3 {
		t.Errorf("kname_walk_step reads d_seq, mnt_parent and mnt_mountpoint %d times, want once each (3): a second read is a validation that belongs in kname_holds", walkReads)
	}
	resetSteps := regexp.MustCompile(`KV\(s->n\)\s*=\s*0\b`)
	for _, l := range lines {
		if resetSteps.MatchString(l.code) && l.fn != "kname_snap" {
			t.Errorf("line %d (%s): resets the step records outside kname_snap: %s", l.n, l.fn, l.code)
		}
	}
	// Each of these is called only where the invariant allows: the two
	// walkers, kname_record (the path identities) and sfo_kname_stash (the
	// open's path stash, from the security_file_open kprobe).
	walkers := map[string]bool{"kname_record": true, "sfo_kname_stash": true}
	for _, callee := range []string{"kname_walk", "kname_snap", "kname_holds"} {
		re := knameCall(callee)
		calls := 0
		for _, l := range lines {
			if l.fn == callee || !re.MatchString(l.code) {
				continue
			}
			calls++
			if !walkers[l.fn] {
				t.Errorf("line %d (%s): calls %s; only kname_record and sfo_kname_stash may", l.n, l.fn, callee)
			}
		}
		if calls == 0 {
			t.Errorf("%s is never called: the ratchet no longer sees the walk", callee)
		}
	}
	// One step body serves both walks: the in-line loop and the bpf_loop
	// callback. If it were copied, the two copies could drift apart, and the
	// kernel would run whichever it can load. It is called by those two only,
	// and bpf_loop is used only to run it.
	stepCall := knameCall("kname_walk_step")
	stepCalls := map[string]int{}
	for _, l := range lines {
		if l.fn != "kname_walk_step" && stepCall.MatchString(l.code) {
			stepCalls[l.fn]++
		}
	}
	if len(stepCalls) != 2 || stepCalls["kname_walk"] != 1 || stepCalls["kname_walk_cb"] != 1 {
		t.Errorf("kname_walk_step must be called exactly once by kname_walk and once by kname_walk_cb, got %v", stepCalls)
	}
	loopCall := knameCall("bpf_loop")
	for _, l := range lines {
		if loopCall.MatchString(l.code) && l.fn != "kname_walk" {
			t.Errorf("line %d (%s): bpf_loop outside kname_walk: %s", l.n, l.fn, l.code)
		}
	}
	// Every walk takes the snapshot.
	if sig := firstLine(in("kname_walk"), regexp.MustCompile(`^kname_walk\(struct kname_scratch \*s,`)); sig == 0 {
		t.Error("kname_walk does not take the snapshot (struct kname_scratch *s) as its first argument")
	}
	// In sfo_kname_stash: snapshot, one walk, then one check, and the stash
	// is written only after it.
	stash := in("sfo_kname_stash")
	sSnap, sWalk, sHolds := firstLine(stash, knameCall("kname_snap")), firstLine(stash, knameCall("kname_walk")), firstLine(stash, knameCall("kname_holds"))
	sWrite := firstLine(stash, regexp.MustCompile(`bpf_map_update_elem\(&d_path_stash`))
	if sSnap == 0 || !(sSnap < sWalk && sWalk <= sHolds && sHolds < sWrite) || lastLine(stash, knameCall("kname_walk")) != sWalk {
		t.Errorf("sfo_kname_stash must snapshot (line %d), walk once (%d), check (%d), then stash (%d)", sSnap, sWalk, sHolds, sWrite)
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
	// Every sequence is read the way a kernel seqcount reader reads it: a
	// load barrier between the first read and the loads it guards, and
	// between those loads and the re-read. Without one arm64 reorders the
	// loads and equal values prove nothing (#14230; round 6 of #14141 refused
	// on arm64 instead, so every arm64 mutation name went unproven).
	fence := knameCall("kname_fence")
	snapBody := in("kname_snap")
	for _, l := range snapBody {
		if strings.Contains(l.code, "__TARGET_ARCH_arm64") {
			t.Errorf("line %d: kname_snap branches on arm64; it takes the same fenced snapshot on every arch", l.n)
		}
	}
	fenceBetween := func(fn string, after, before *regexp.Regexp, what string) {
		t.Helper()
		ls := in(fn)
		a := firstLine(ls, after)
		if a == 0 {
			t.Errorf("%s: no line matches %s", fn, after)
			return
		}
		f, b := 0, 0
		for _, l := range ls {
			if l.n <= a {
				continue
			}
			if f == 0 && fence.MatchString(l.code) {
				f = l.n
			}
			if b == 0 && before.MatchString(l.code) {
				b = l.n
			}
		}
		if f == 0 || b == 0 || f > b {
			t.Errorf("%s: %s: want kname_fence after line %d and before the first guarded read (line %d), got the fence at line %d", fn, what, a, b, f)
		}
	}
	fenceBetween("kname_snap", regexp.MustCompile(`fseq = BPF_CORE_READ`), regexp.MustCompile(`root\.dentry`), "fs->seq before the root")
	fenceBetween("kname_snap", knameCall("kname_mount_seq"), regexp.MustCompile(`KV\(s->fs\)\s*=`), "mount_lock before the walks read any mount")
	fenceBetween("kname_walk_step", regexp.MustCompile(`d_seq\.seqcount\.sequence`), regexp.MustCompile(`d_hash|d_parent|d_name`), "d_seq before the name and parent")
	holdsBody := in("kname_holds")
	if f, r := firstLine(holdsBody, fence), firstLine(holdsBody, regexp.MustCompile(`BPF_CORE_READ|kname_mount_seq\(`)); f == 0 || r == 0 || f > r {
		t.Errorf("kname_holds: want kname_fence (line %d) before the first re-read (line %d)", f, r)
	}
	// On arm64 the fence must stay a fetching atomic: a non-fetching add JITs
	// to STADD, which orders nothing. TestArm64ObjectFencesEveryKernelNameWalk
	// checks the committed object carries it.
	fenceBody := in("kname_fence")
	fb := make([]string, 0, len(fenceBody))
	for _, l := range fenceBody {
		fb = append(fb, l.code)
	}
	if !regexp.MustCompile(`#if defined\(__TARGET_ARCH_arm64\)\nKV\(s->fenced\) = __sync_fetch_and_add\(&s->fence, 1\);\n#else`).MatchString(strings.Join(fb, "\n")) {
		t.Errorf("kname_fence's arm64 branch must store the result of __sync_fetch_and_add (a BPF_FETCH atomic):\n%s", strings.Join(fb, "\n"))
	}
	if firstWalk == lastWalk {
		t.Error("kname_record walks only once: a rename's two names must share the snapshot")
	}
}
