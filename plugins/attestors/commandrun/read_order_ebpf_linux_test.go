// jade:ring merge-queue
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
	"sort"
	"strings"
	"testing"
)

// TestReadOrderEBPFGoPatternAndAHeldDescriptor is the read-order report in
// the kernel. A shell replays go's build-ID update of a link output: cat
// reads the file and closes it, an O_RDWR open writes it (never reading), cat
// copies it out. Then a control the rule must refuse: a read-only descriptor
// held across another process's truncating write, read after it.
//
//   - the first cat's open is reported read, released before the O_RDWR open
//     was recorded, so it read only the bytes it began on;
//   - the O_RDWR open is reported with write intent and never read;
//   - the held descriptor is reported read and released after the write open
//     began, so no digest bound to its open may stand for what it read.
func TestReadOrderEBPFGoPatternAndAHeldDescriptor(t *testing.T) {
	requireEBPFAndFanotify(t)
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o777) //nolint:gosec // the tracee may run as SUDO_UID
	f := filepath.Join(dir, "a.out")
	// The path is the script's $1, quoted everywhere, so a TMPDIR with a space
	// changes nothing.
	script := `set -e
f=$1
printf link > "$f"
cat "$f" > /dev/null
sh -c 'exec 3<>"$1"; printf LINKED >&3; exec 3>&-' sh "$f"
cat "$f" > /dev/null
exec 4<"$f"
sh -c 'printf late > "$1"' sh "$f"
cat <&4 > /dev/null
exec 4<&-
`
	rc := runUnderEBPFRun(t, []string{"/bin/sh", "-c", script, "sh", f})
	if rc.ExitCode != 0 {
		t.Fatalf("exit %d: %s", rc.ExitCode, rc.Stderr)
	}
	if rc.readOrders == nil {
		if !kernelCountsEntryProbeMisses(t) && strings.Contains(rc.unreadUnobserved, "not measured") {
			// Before 6.7 nothing reports an entry kprobe's skipped runs, so no
			// report is evidence: the tracer must keep none (fail closed). Not
			// a skip: the kernel matrix fails a cell on an unexpected skip.
			t.Logf("this kernel cannot vouch for a read-order report, and none was kept: %s", rc.unreadUnobserved)
			return
		}
		t.Fatalf("the tracer kept no read-order reports: %q", rc.unreadUnobserved)
	}
	type open struct {
		comm string
		o    openOrder
		rec  readOrder
		ok   bool
	}
	var opens []open
	for _, p := range rc.Processes {
		for _, o := range p.openOrder[f] {
			rec, ok := rc.readOrders[unreadRelease{tid: o.tid, ts: o.ts, id: o.id}]
			opens = append(opens, open{p.Comm, o, rec, ok})
		}
	}
	sort.Slice(opens, func(i, j int) bool { return opens[i].o.ts < opens[j].o.ts })
	for _, o := range opens {
		t.Logf("%s ts=%d read=%v write=%v report=%v %+v", o.comm, o.o.ts, o.o.read, o.o.write, o.ok, o.rec)
	}
	var rdwr, held *open
	var preCat *open
	for i := range opens {
		o := &opens[i]
		switch {
		case o.o.write && o.o.read && rdwr == nil:
			rdwr = o
		case o.o.write && o.o.read && rdwr != nil:
			// the truncating write of the control is write-only or read-write by shell
		case !o.o.write && o.comm == "cat" && preCat == nil:
			preCat = o
		case !o.o.write && o.comm == "sh" && o.o.read:
			held = o
		}
	}
	if preCat == nil || rdwr == nil || held == nil {
		t.Fatalf("the replay's opens were not all traced: pre-cat=%v rdwr=%v held=%v", preCat != nil, rdwr != nil, held != nil)
	}
	if !preCat.ok || !preCat.rec.read || preCat.rec.other || preCat.rec.releaseNs == 0 || preCat.rec.releaseNs >= rdwr.o.ts {
		t.Errorf("the read before the rewrite must be reported read and released before the O_RDWR open (ts %d): %+v ok=%v", rdwr.o.ts, preCat.rec, preCat.ok)
	}
	if !rdwr.ok || !rdwr.rec.writeIntent || rdwr.rec.read {
		t.Errorf("the O_RDWR open must be reported with write intent and never read: %+v ok=%v", rdwr.rec, rdwr.ok)
	}
	var lastWriteOpen uint64
	for _, o := range opens {
		if o.o.write && o.o.ts > lastWriteOpen {
			lastWriteOpen = o.o.ts
		}
	}
	if !held.ok || !held.rec.read || held.rec.releaseNs <= lastWriteOpen {
		t.Errorf("a descriptor held across a write must be reported released after the write open (ts %d): %+v ok=%v", lastWriteOpen, held.rec, held.ok)
	}
}
