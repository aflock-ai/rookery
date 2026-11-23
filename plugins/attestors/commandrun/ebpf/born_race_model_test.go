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

package ebpf

import (
	"fmt"
	"testing"
)

// The protocol model: the ledger's race notes (born_on_touch, born_note_racer,
// born_on_death and the birth test in born_on_open, openat_kprobe.bpf.c) as
// sequentially consistent steps. The barriers in the C source make the sides
// see each other in some order; this checks every order.
//
// Every race byte is stored 1 by a plain one-byte store and never cleared or
// OR-ed (a read-modify-write could write over a concurrent store; the ratchet in
// born_ledger_ratchet_test.go holds the C source to it), so each step is one
// atomic effect here.
//
// One key (ext2/3/4: dev and inode number, no generation) is borne by a run of
// inodes. The first ones (A) each get a toucher and a death, running together
// and both finished before the number comes back (an inode is freed only after
// its last descriptor is closed and its last name is gone). The last inode (B)
// is born by a task of the build: creator, one toucher that takes the write
// count and, optionally, B's own death, all interleaved step by step. A toucher
// of A may be a task writing through a descriptor it kept after the unlink: it
// runs after the death, so it is part of the first phase.
//
// Ground truth is B's: the build raced an outsider (the toucher of B is outside)
// or not. The verdict is read in every state in which the creator is done (the
// other actors stopped wherever they are, as a preempted task is). Two errors
// are tracked:
//
//	lost:   the verdict says "build" while an outsider's write count was in
//	        the creator's read of it.
//	leaked: the verdict says "outside" though B has no outside toucher, so a
//	        bit an earlier inode left on the key was taken for B's.
//
// "unknown" is never an error: it is the refusal. Every state reaching neither
// error is accepted, which is the property the design needs (never a wrong
// claim), not that every race is placed.

type mkey struct {
	entry, eRaced, eDied, eOther, eDead bool
	ePreLin, ePreOut, ePostLin, ePost   bool // ePost: the outside bit
	note, nLin, nOut, nDead             bool
	noteGen                             int
	nlinkZero                           bool
	wc                                  int
	outCounted                          bool // the outside toucher of B has taken its write count
}

// mregs are one actor's registers.
type mregs struct {
	skip, dead, foundEntry, nameless, raced, sawOut bool
	elem, seenWc                                    int
}

type mstate struct {
	k mkey
	r [4]mregs
}

type mstep func(m *mkey, r *mregs)

// mopts picks the rule under test, so the checker can be shown to tell the
// designs apart.
type mopts struct {
	// noteAfterCount: the toucher takes the write count before it notes (the
	// first design, rejected in review).
	noteAfterCount bool
	// deathDeletes: the death marks nothing and deletes the note (the code the
	// two criticals were found in).
	deathDeletes bool
	// noEntryMark: neither the death nor the birth that finds the key taken
	// marks the entry died.
	noEntryMark bool
	// noRecheck: a toucher never reads the link count, so a write through a
	// descriptor kept past the unlink leaves an unmarked note.
	noRecheck bool
}

func (m *mkey) setBit(out bool) {
	if out {
		m.ePost = true
	} else {
		m.ePostLin = true
	}
}

// toucherSteps is born_on_touch -> born_note_racer: look the entry up (present:
// the bit goes there and that is all), store the note, fence, look the entry up
// again, read the link count behind that fence and, on 0, mark the note dead,
// fence and mark the entry. count: it then takes the write count.
func toucherSteps(out, count bool, o mopts) []mstep {
	steps := []mstep{
		func(m *mkey, r *mregs) { // entry lookup
			if m.entry && !(o.deathDeletes && m.eDead) {
				m.setBit(out)
				r.skip = true
			}
		},
		func(m *mkey, r *mregs) { // note lookup or insert
			if r.skip {
				return
			}
			if !m.note {
				m.note, m.noteGen = true, m.noteGen+1
				m.nLin, m.nOut, m.nDead = false, false, false
			}
			r.elem = m.noteGen
		},
		func(m *mkey, r *mregs) { // set the bit in the element looked up; spent already: lost
			if !r.skip && m.note && m.noteGen == r.elem {
				if out {
					m.nOut = true
				} else {
					m.nLin = true
				}
			}
		},
		func(m *mkey, r *mregs) {}, // born_fence
		func(m *mkey, r *mregs) { // entry lookup again
			if !r.skip && m.entry && !(o.deathDeletes && m.eDead) {
				m.setBit(out)
			}
		},
	}
	if !o.noRecheck {
		steps = append(steps,
			func(m *mkey, r *mregs) { r.dead = !r.skip && m.nlinkZero }, // read i_nlink
			func(m *mkey, r *mregs) { // mark the note dead
				if r.dead && m.note && m.noteGen == r.elem {
					m.nDead = true
				}
			},
			func(m *mkey, r *mregs) {}, // born_fence
			func(m *mkey, r *mregs) { // mark the entry
				if r.dead && m.entry && !o.noEntryMark {
					m.eDied = true
				}
			},
		)
	}
	if count {
		inc := func(m *mkey, r *mregs) {
			m.wc++
			m.outCounted = m.outCounted || out
		}
		if o.noteAfterCount {
			steps = append([]mstep{inc}, steps...)
		} else {
			steps = append(steps, inc)
		}
	}
	return steps
}

// killerSteps is born_on_death: the link count stored, a fence, then the entry
// marked died, or, with none, the note marked dead. Nothing is deleted.
func killerSteps(o mopts) []mstep {
	if o.deathDeletes {
		// born_on_death as parked: the entry is marked dead (touchers then skip
		// it and go to pre_open) and says "other" when it found a note; then the
		// note is deleted by whatever a second lookup finds, one a toucher
		// stored since included.
		return []mstep{
			func(m *mkey, r *mregs) { m.nlinkZero = true },
			func(m *mkey, r *mregs) {},
			func(m *mkey, r *mregs) {
				if m.entry {
					m.eDead = true // the entry is dead: touchers skip it
					if m.note {
						m.eOther = true
					}
				}
			},
			func(m *mkey, r *mregs) { m.note = false },
		}
	}
	return []mstep{
		func(m *mkey, r *mregs) { m.nlinkZero = true },
		func(m *mkey, r *mregs) {}, // born_fence
		func(m *mkey, r *mregs) { // entry lookup
			if m.entry {
				if !o.noEntryMark {
					m.eDied = true
				}
				r.foundEntry = true
			}
		},
		func(m *mkey, r *mregs) { // none: the note
			if !r.foundEntry && m.note {
				m.nDead = true
			}
		},
	}
}

// creatorSteps is born_on_open's birth: insert the entry (a key already taken is
// the number coming back: died), fence, read the link count, the write count,
// run the test, and spend the note.
func creatorSteps(o mopts) []mstep {
	// the parked rules had no died mark on the creator's side
	marks := !o.noEntryMark && !o.deathDeletes
	return []mstep{
		func(m *mkey, r *mregs) { // insert, or find the key taken
			if m.entry {
				if marks {
					m.eDied = true
				}
			} else {
				m.entry = true
			}
		},
		func(m *mkey, r *mregs) {}, // born_fence
		func(m *mkey, r *mregs) { r.nameless = m.nlinkZero },
		func(m *mkey, r *mregs) { r.seenWc, r.sawOut = m.wc, m.outCounted },
		func(m *mkey, r *mregs) { r.raced = r.seenWc != 1 }, // the creator's own open counts 1
		func(m *mkey, r *mregs) { // born nameless: nothing sees it die
			if r.nameless && marks {
				m.eDied = true
			}
		},
		func(m *mkey, r *mregs) { // read pre_open, spend it
			if m.note {
				if m.nDead && marks {
					m.eDied = true
				}
				if r.raced {
					m.ePreLin = m.ePreLin || m.nLin
					m.ePreOut = m.ePreOut || m.nOut
				}
				m.note = false
			}
		},
		func(m *mkey, r *mregs) { // the birth is recorded raced
			if r.raced {
				m.eRaced = true
			}
		},
	}
}

// verdict is raceVerdictOf with no lost note: the order of its cases.
func (m *mkey) verdict() string {
	switch {
	case !m.eRaced:
		return ""
	case m.eDied:
		return RacersUnknown
	case m.ePreOut || m.ePost:
		return RacersOutside
	case m.eOther:
		return RacersUnknown
	case m.ePreLin || m.ePostLin:
		return RacersBuild
	}
	return RacersUnknown
}

type mnode struct {
	s   mstate
	pcs [4]int
}

// explore visits every interleaving of up to four actors from s, once per
// distinct (state, program counters), and calls visit on each node (true: stop). done holds
// the states every actor finished.
func explore(s mstate, actors [4][]mstep, visit func(mstate, [4]int, string) bool, done map[mstate]bool) (nodes int) {
	seen := map[mnode]bool{}
	stopped := false
	var walk func(n mnode, trace string)
	walk = func(n mnode, trace string) {
		if stopped || seen[n] {
			return
		}
		seen[n] = true
		nodes++
		if visit != nil && visit(n.s, n.pcs, trace) {
			stopped = true
			return
		}
		fin := true
		for i, steps := range actors {
			if n.pcs[i] < len(steps) {
				fin = false
				next := n
				steps[n.pcs[i]](&next.s.k, &next.s.r[i])
				next.pcs[i]++
				walk(next, fmt.Sprintf("%s%c%d ", trace, 'c'+rune(i), n.pcs[i]))
			}
		}
		if fin && done != nil {
			done[n.s] = true
		}
	}
	walk(mnode{s: s}, "")
	return nodes
}

// earlier is one inode that bore the key before B: a toucher (outside or not,
// counted or a write through a descriptor it kept) and the death, both finished
// before the number came back.
type earlier struct {
	none, out, count bool // none: nobody touched it in the trace
}

func earlierInodes() []earlier {
	return []earlier{{none: true}, {out: true, count: true}, {count: true}, {out: true}, {}}
}

// startStates are the key's states before B: after none, one, two or three earlier inodes
// each ran their toucher and death, from a key with no entry or an entry a lineage
// birth made, and with or without a leftover note.
func startStates(o mopts) (starts []mstate, nodes int) {
	cur := map[mstate]bool{}
	for _, entry := range []bool{false, true} {
		for _, note := range []int{0, 1, 2} {
			var s mstate
			s.k.wc = 1
			s.k.entry = entry
			if note > 0 {
				s.k.note, s.k.noteGen = true, 1
				s.k.nOut, s.k.nLin = note == 1, note == 2
			}
			cur[s] = true
		}
	}
	// A key nobody touched or died on is the only start with no earlier inode: a
	// note or an entry on it would be an earlier inode's.
	all := map[mstate]bool{{k: mkey{wc: 1}}: true}
	for round := 0; round < 3; round++ {
		if round > 0 {
			for s := range cur {
				all[s] = true
			}
		}
		next := map[mstate]bool{}
		for s := range cur {
			for _, e := range earlierInodes() {
				var actors [4][]mstep
				if !e.none {
					actors[0] = toucherSteps(e.out, e.count, o)
				}
				actors[1] = killerSteps(o)
				nodes += explore(s, actors, nil, next)
			}
		}
		// the inode is freed: the next one is alive, holds only its creator's count
		cur = map[mstate]bool{}
		for s := range next {
			s.k.nlinkZero, s.k.wc, s.k.outCounted = false, 1, false
			s.r = [4]mregs{}
			cur[s] = true
		}
	}
	for s := range cur {
		all[s] = true
	}
	for s := range all {
		starts = append(starts, s)
	}
	return starts, nodes
}

type modelResult struct {
	starts, nodes int
	lost, leaked  int
	build         int // states that placed a build-only race correctly
	example       string
}

// runModel checks B's birth from every start state: the creator, an outside
// toucher, a toucher of the build, or both, and B's own death, every
// interleaving.
func runModel(o mopts, firstError bool) modelResult {
	var res modelResult
	starts, n := startStates(o)
	res.starts, res.nodes = len(starts), n
	for _, s := range starts {
		for _, cast := range []struct{ out, lin bool }{{true, false}, {false, true}, {true, true}} {
			for _, kill := range []bool{false, true} {
				var actors [4][]mstep
				actors[0] = creatorSteps(o)
				if cast.out {
					actors[1] = toucherSteps(true, true, o)
				}
				if cast.lin {
					actors[2] = toucherSteps(false, true, o)
				}
				if kill {
					actors[3] = killerSteps(o)
				}
				res.nodes += explore(s, actors, func(m mstate, pcs [4]int, trace string) bool {
					if pcs[0] != len(actors[0]) {
						return false
					}
					switch v := m.k.verdict(); {
					case v == RacersBuild && m.r[0].sawOut:
						res.lost++
						if res.example == "" {
							res.example = fmt.Sprintf("lost: the outside toucher was counted, verdict build, from %+v by %s", s.k, trace)
						}
					case v == RacersOutside && !cast.out:
						res.leaked++
						if res.example == "" {
							res.example = fmt.Sprintf("leaked: no outside toucher of B, verdict outside, from %+v by %s", s.k, trace)
						}
					case v == RacersBuild:
						res.build++
					}
					return firstError && res.lost+res.leaked > 0
				}, nil)
				if firstError && res.lost+res.leaked > 0 {
					return res
				}
			}
		}
	}
	return res
}

// TestRaceProtocolNeverMisclassifies is the property: with the rules as built,
// across every death and reuse of the number, no interleaving calls a race the
// build's while an outsider holds the write count, and none calls it outside on
// bits an earlier inode left. The two criticals of the review that parked the
// last design are interleavings of this model (a death deleting a note an
// outsider has just stored; a write through a kept descriptor after the death
// storing a note nothing spends), and each variant of the rules that lets one
// through is shown to fail, so the checker can tell the designs apart.
func TestRaceProtocolNeverMisclassifies(t *testing.T) {
	good := runModel(mopts{}, false)
	if good.lost != 0 || good.leaked != 0 {
		t.Fatalf("the rules as built misclassify: %d lost, %d leaked of %d nodes; %s", good.lost, good.leaked, good.nodes, good.example)
	}
	if good.build == 0 {
		t.Fatal("the rules as built never say build: the model checks nothing worth having")
	}
	for _, c := range []struct {
		name string
		o    mopts
	}{
		{"the note is taken after the write count", mopts{noteAfterCount: true}},
		{"a death deletes the note and marks nothing", mopts{deathDeletes: true}},
		{"neither a death nor a reborn key marks the entry", mopts{noEntryMark: true}},
		{"a toucher never reads the link count", mopts{noRecheck: true}},
	} {
		r := runModel(c.o, true) // the first wrong answer is the proof
		t.Logf("%s: %s", c.name, r.example)
		if r.lost+r.leaked == 0 {
			t.Errorf("%s: the model found no error: it cannot tell the designs apart", c.name)
		}
	}
	t.Logf("as built: %d start states, %d nodes, 0 lost, 0 leaked, %d build placements kept", good.starts, good.nodes, good.build)
}
