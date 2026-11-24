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
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

func pte(dev, ino uint64, tid, tgid, ns uint32) *ebpf.ProcTargetEvent {
	return &ebpf.ProcTargetEvent{Dev: dev, Ino: ino, Tid: tid, TGID: tgid, Ns: ns, Start: 99, Name: "comm"}
}

func TestProcTargetsKeepOneAnswerPerInode(t *testing.T) {
	var p procRecords
	p.noteTarget(pte(26, 7, 100, 100, 4026531836))
	p.noteTarget(pte(26, 7, 100, 100, 4026531836)) // a second open of the same inode
	p.noteTarget(pte(26, 8, 101, 100, 4026531836))
	d := p.diagnostics(seenCap(&p))
	if len(d.Targets) != 2 || !d.TargetsObserved {
		t.Fatalf("want two entries and observed, got %+v", d)
	}
	if d.Targets[0].Ino != 7 || d.Targets[1].Ino != 8 {
		t.Fatalf("entries not sorted by inode: %+v", d.Targets)
	}
}

// An inode the kernel answered two ways has no answer a read can lean on.
func TestProcTargetsDropAnInodeAnsweredTwoWays(t *testing.T) {
	var p procRecords
	p.noteTarget(pte(26, 7, 100, 100, 1))
	p.noteTarget(pte(26, 7, 200, 200, 1))
	p.noteTarget(pte(26, 7, 100, 100, 1)) // back to the first answer: still no answer
	d := p.diagnostics(seenCap(&p))
	if len(d.Targets) != 0 || d.TargetConflicts != 1 {
		t.Fatalf("a conflicting inode must leave no entry and be counted: %+v", d)
	}
}

func TestProcTargetsPastTheCapAreNotObserved(t *testing.T) {
	var p procRecords
	for i := 0; i <= maxProcTargets; i++ {
		p.noteTarget(pte(26, uint64(i), 1, 1, 1))
	}
	if d := p.diagnostics(seenCap(&p)); d.TargetsObserved {
		t.Fatal("a list that stopped growing is no inventory")
	}
}

func TestProcRenamesPastTheCapAreNotObserved(t *testing.T) {
	var p procRecords
	for i := 0; i <= maxProcRenames; i++ {
		p.noteRename(&ebpf.ProcRenameEvent{Tid: 5, TGID: 5})
	}
	if d := p.diagnostics(seenCap(&p)); d.RenamesObserved {
		t.Fatal("a rename list past its cap is incomplete")
	}
}

func TestProcObservedFollowsTheTracersMeasure(t *testing.T) {
	var p procRecords
	p.noteTarget(pte(26, 7, 1, 1, 1))
	d := p.diagnostics(ebpf.ProcCapture{})
	if d.TargetsObserved || d.RenamesObserved {
		t.Fatalf("nothing measured, nothing observed: %+v", d)
	}
	if p.diagnostics(ebpf.ProcCapture{Unread: "no map"}) != nil {
		t.Fatal("an object with no proc records reports none at all")
	}
}

// The policy reads these names; TestProcWireNames in judge-api's pushpolicy
// holds the other end.
func TestProcWireNames(t *testing.T) {
	var p procRecords
	p.noteTarget(pte(26, 7, 100, 90, 4026531836))
	p.noteRename(&ebpf.ProcRenameEvent{Tid: 100, TGID: 90, EventHeader: ebpf.EventHeader{TGID: 91}})
	raw, err := json.Marshal(p.diagnostics(seenCap(&p)))
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"targetsObserved":true,"targets":[{"dev":26,"ino":7,"tid":100,"tgid":90,"ns":4026531836,"start":"99","name":"comm"}],` +
		`"renamesObserved":true,"renames":[{"tid":100,"tgid":90,"by":91}]}`
	if string(raw) != want {
		t.Fatalf("wire form changed:\n got %s\nwant %s", raw, want)
	}
}

// seenCap is a tracer measure that agrees with what the dispatcher received.
func seenCap(p *procRecords) ebpf.ProcCapture {
	return ebpf.ProcCapture{TargetsObserved: true, RenamesObserved: true, Targets: p.targetsSeen, Renames: p.renamesSeen}
}

// A record the kernel put on the ring and the dispatcher never received (the
// loop stopped early) leaves the list short, so it is no inventory.
func TestProcRecordsFewerThanTheKernelSentAreNotObserved(t *testing.T) {
	var p procRecords
	p.noteTarget(pte(26, 7, 1, 1, 1))
	p.noteRename(&ebpf.ProcRenameEvent{Tid: 5, TGID: 5})
	c := seenCap(&p)
	c.Targets++
	c.Renames++
	if d := p.diagnostics(c); d.TargetsObserved || d.RenamesObserved {
		t.Fatalf("the kernel sent more than arrived: %+v", d)
	}
}

// Conflicting inodes are remembered too, so they count against the cap: an
// attacker cannot grow the list by making inodes answer two ways.
func TestProcTargetsCapCountsConflictsToo(t *testing.T) {
	var p procRecords
	for i := 0; i < maxProcTargets; i++ {
		p.noteTarget(pte(26, uint64(i), 1, 1, 1))
		p.noteTarget(pte(26, uint64(i), 2, 2, 1))
	}
	p.noteTarget(pte(26, uint64(maxProcTargets), 1, 1, 1))
	if len(p.targets)+len(p.conflict) > maxProcTargets || !p.overflow {
		t.Fatalf("kept %d entries and %d conflicts, overflow %v", len(p.targets), len(p.conflict), p.overflow)
	}
}

// A start time is nanoseconds since boot: past 104 days of uptime it exceeds
// 2^53, which a float64 JSON reader rounds, so two processes could read as one.
// It is signed as a decimal string, exact for every uint64.
func TestProcTargetStartSurvivesAFloat64Reader(t *testing.T) {
	const start = uint64(1)<<53 + 1
	raw, err := json.Marshal(ProcTarget{Dev: 26, Ino: 7, Start: start, Name: "comm"})
	if err != nil {
		t.Fatal(err)
	}
	var back ProcTarget
	if err := json.Unmarshal(raw, &back); err != nil || back.Start != start {
		t.Fatalf("round trip: %v, start %d, want %d (%s)", err, back.Start, start, raw)
	}
	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatal(err)
	}
	if _, isString := generic["start"].(string); !isString {
		t.Fatalf("start is %T in %s: a JSON number would be rounded by a float64 reader", generic["start"], raw)
	}
}
