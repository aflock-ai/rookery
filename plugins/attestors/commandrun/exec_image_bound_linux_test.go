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

//go:build linux

package commandrun

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// execImageBound over the whole value space of its inputs, from the
// attacker's side: the attacker controls the file (its bytes, ctime by
// writing, size, inode by replacing it, when it was last touched) and cannot
// control what the kernel recorded. Each input has a good value and the
// values an attacker's action can leave it with. The guard must say yes for
// exactly one combination, the one where nothing moved, and no for every
// other, so a conjunct that is dropped or loosened turns a no into a yes
// somewhere in the cross product.
func TestExecImageBound_OnlyTheUntouchedCombinationIsBound(t *testing.T) {
	execAt := time.Unix(1_800_000_000, 500_000_000)
	const sec, nsec = int64(1_799_999_900), int64(123_456_789) // 100 s before the exec

	k := func(valid bool) kernelImageState {
		return kernelImageState{valid: valid, dev: 7, ino: 42, ctimeSec: sec, ctimeNsec: nsec, size: 4096}
	}
	type dim struct {
		name string
		vals []string
		good string
	}
	dims := []dim{
		{"state", []string{"captured", "absent"}, "captured"},
		{"dev", []string{"same", "other"}, "same"},
		{"ino", []string{"same", "other"}, "same"},
		{"ctime_sec", []string{"same", "later", "earlier"}, "same"},
		{"ctime_nsec", []string{"same", "later", "earlier"}, "same"},
		{"size", []string{"same", "bigger", "smaller"}, "same"},
		{"age", []string{"100s", "exactly_margin", "just_inside", "same_instant", "after_exec", "unknown_exec"}, "100s"},
		{"fs", []string{"kernel", "other"}, "kernel"},
		{"protection", []string{"guaranteed", "not_guaranteed", "unknown"}, "guaranteed"},
	}
	idx := make([]int, len(dims))
	want := 1
	for _, d := range dims {
		want *= len(d.vals)
	}
	total, bound := 0, 0
	for {
		pick := map[string]string{}
		for i, d := range dims {
			pick[d.name] = d.vals[idx[i]]
		}
		ks := k(pick["state"] == "captured")
		h := hashedImage{id: fileIdentity{dev: 7, ino: 42, ctimeSec: sec, ctimeNsec: nsec, size: 4096}, kernelFS: pick["fs"] == "kernel"}
		if pick["dev"] == "other" {
			h.id.dev = 8
		}
		if pick["ino"] == "other" {
			h.id.ino = 43
		}
		switch pick["ctime_sec"] {
		case "later":
			h.id.ctimeSec++
		case "earlier":
			h.id.ctimeSec--
		}
		switch pick["ctime_nsec"] {
		case "later":
			h.id.ctimeNsec++
		case "earlier":
			h.id.ctimeNsec--
		}
		switch pick["size"] {
		case "bigger":
			h.id.size++
		case "smaller":
			h.id.size--
		}
		at := execAt
		switch pick["age"] {
		case "exactly_margin":
			at = time.Unix(sec, nsec).Add(execImageAgeMargin)
		case "just_inside":
			at = time.Unix(sec, nsec).Add(execImageAgeMargin - time.Nanosecond)
		case "same_instant":
			at = time.Unix(sec, nsec)
		case "after_exec":
			at = time.Unix(sec, nsec).Add(-time.Second)
		case "unknown_exec":
			at = time.Time{}
		}
		prot := map[string]imageProtection{"guaranteed": protectionGuaranteed, "not_guaranteed": protectionNotGuaranteed, "unknown": protectionUnknown}[pick["protection"]]

		got := execImageBound(ks, h, at, prot)
		total++
		// The boundary value (ctime exactly the margin before the exec) is
		// the one the guard accepts besides the 100 s one: C0 <= exec - 2s.
		allGood := true
		for _, d := range dims {
			v := pick[d.name]
			if v != d.good && !(d.name == "age" && v == "exactly_margin") {
				allGood = false
			}
		}
		if got != allGood {
			t.Errorf("execImageBound = %v for %v, want %v", got, pick, allGood)
		}
		if got {
			bound++
		}
		// odometer
		i := len(idx) - 1
		for ; i >= 0; i-- {
			idx[i]++
			if idx[i] < len(dims[i].vals) {
				break
			}
			idx[i] = 0
		}
		if i < 0 {
			break
		}
	}
	// 2 age values bind (100s and the exact margin): both are "untouched".
	if bound != 2 || total != want {
		t.Fatalf("%d of %d combinations bound, want 2 (the untouched state at two ages) of a full cross product", bound, total)
	}
}

// The wall-clock conversion: an event stamped now is converted to now, and
// no stamp is "unknown".
func TestExecRealtime_ConvertsTheEventsMonotonicStamp(t *testing.T) {
	if !execRealtime(0, sampleSuspend()).IsZero() {
		t.Fatal("an event with no timestamp must have no exec time")
	}
	mono := monoNow(t)
	before := time.Now()
	got := execRealtime(mono, sampleSuspend())
	after := time.Now()
	if got.Before(before.Add(-50*time.Millisecond)) || got.After(after.Add(50*time.Millisecond)) {
		t.Fatalf("execRealtime(now) = %v, want within 50ms of %v..%v", got, before, after)
	}
	if d := execRealtime(mono+uint64(5*time.Second), sampleSuspend()).Sub(got); d < 4900*time.Millisecond || d > 5100*time.Millisecond {
		t.Fatalf("5s later converts %v later, want 5s", d)
	}
}

// A file renamed over the path after the exec is another inode: the hash
// is refused for the identity, so there is no digest to label at all.
func TestEBPFExecve_RenamedOverImageHasNoMappedDigest(t *testing.T) {
	kernelProtects(t)
	img := stageImage(t, "original bytes")
	ev := img.event(t, reapedPID(t), 10*time.Second)

	other := filepath.Join(filepath.Dir(img.path), "other")
	if err := os.WriteFile(other, []byte("original bytes"), 0o755); err != nil { // same size and bytes, other inode
		t.Fatal(err)
	}
	if err := os.Rename(other, img.path); err != nil {
		t.Fatal(err)
	}
	var now syscall.Stat_t
	if err := syscall.Stat(img.path, &now); err != nil {
		t.Fatal(err)
	}
	if now.Ino == img.st.Ino {
		t.Skip("the filesystem reused the inode number at once; the staging did not produce another inode")
	}
	pi := record(t, ev)
	if pi.ExeDigestSource == ExeDigestSourceMappedImage || pi.ExeDigest != nil {
		t.Fatalf("a different inode renamed over the image was labelled %q with digest %v", pi.ExeDigestSource, pi.ExeDigest)
	}
}
