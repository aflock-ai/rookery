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

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// esWorld is a small kernel: eight pids, so they recycle constantly, a
// global pidversion counter, foreign processes, and tracer probes on the
// command's pid before the launch and after the command exits. It records
// the stream and, independently of the state machine, the command's images.
type esWorld struct {
	rng    *rand.Rand
	ver    uint32
	bin    int
	used   map[int]bool
	live   []*esSim
	stream []*esMessage
	want   []string
}

type esSim struct {
	tok, parent esToken
	tree, root  bool
	images      []string // [0] is the inherited image
	exit        int
}

func (w *esWorld) newTok(pid int) esToken {
	w.ver++
	return esToken{PID: pid, Version: w.ver}
}

func (w *esWorld) freePid() int {
	for _, i := range w.rng.Perm(8) {
		if !w.used[100+i] {
			return 100 + i
		}
	}
	return 0
}

func (w *esWorld) fork(parent *esSim, pid int, drop bool) *esSim {
	c := &esSim{tok: w.newTok(pid), parent: parent.tok, tree: parent.tree, images: []string{parent.images[len(parent.images)-1]}}
	w.used[pid] = true
	w.live = append(w.live, c)
	if !drop {
		w.stream = append(w.stream, esFork(parent.tok, parent.parent, c.tok))
	}
	return c
}

func (w *esWorld) exec(p *esSim) {
	w.bin++
	img, tok := fmt.Sprintf("/bin/p%d", w.bin), w.newTok(p.tok.PID)
	w.stream = append(w.stream, esExec(p.tok, p.parent, tok, img))
	p.tok, p.images = tok, append(p.images, img)
}

func (w *esWorld) exit(p *esSim) {
	p.exit = w.rng.IntN(4)
	w.stream = append(w.stream, esExit(p.tok, p.parent, p.exit<<8))
	w.used[p.tok.PID] = false
	w.live = slices.DeleteFunc(w.live, func(q *esSim) bool { return q == p })
	for i, img := range p.images[1:] { // the inherited image did nothing
		if p.tree {
			code := 0
			if i == len(p.images)-2 {
				code = p.exit
			}
			w.want = append(w.want, fmt.Sprintf("%d<-%d %s exit=%d", p.tok.PID, p.parent.PID, img, code))
		}
	}
}

func (w *esWorld) pick(tree bool) *esSim {
	c := make([]*esSim, 0, len(w.live))
	for _, p := range w.live {
		if p.tree == tree {
			c = append(c, p)
		}
	}
	if len(c) == 0 {
		return nil
	}
	return c[w.rng.IntN(len(c))]
}

func (w *esWorld) foreign(launchd *esSim) {
	p := w.pick(false)
	switch op := w.rng.IntN(3); {
	case op == 0 || p == nil:
		if pid := w.freePid(); pid > 0 {
			w.fork(launchd, pid, false)
		}
	case op == 1:
		w.exec(p)
	default:
		w.exit(p)
	}
}

// probe evicts whatever holds pid, then forks, execs and exits a tracer
// child on it.
func (w *esWorld) probe(tracer *esSim, pid int) {
	for _, p := range w.live {
		if p.tok.PID == pid {
			w.exit(p)
			break
		}
	}
	p := w.fork(tracer, pid, false)
	w.exec(p)
	w.exit(p)
}

func esRunWorld(seed uint64) (s *esState, rootPid int, want []string) {
	w := &esWorld{rng: rand.New(rand.NewPCG(seed, 13428)), ver: 100, used: map[int]bool{}}
	launchd := &esSim{tok: esLaunchd, images: []string{"/sbin/launchd"}}
	tracer := &esSim{tok: esTracer, parent: esLaunchd, images: []string{"/usr/local/bin/cilock"}}
	rootPid = 100 + w.rng.IntN(8)
	for range 5 + w.rng.IntN(20) {
		if w.rng.IntN(4) == 0 {
			w.probe(tracer, rootPid)
		} else {
			w.foreign(launchd)
		}
	}
	w.probe(tracer, rootPid) // the readiness probe: exec applied, then observed()
	boundary := len(w.stream)
	root := w.fork(tracer, rootPid, w.rng.IntN(3) == 0)
	root.tree, root.root = true, true
	w.exec(root)
	noteAt := boundary + w.rng.IntN(len(w.stream)-boundary+1)
	for range 20 + w.rng.IntN(60) {
		p := w.pick(true)
		if p == nil {
			break
		}
		switch w.rng.IntN(6) {
		case 0:
			if pid := w.freePid(); pid > 0 {
				w.fork(p, pid, false)
			}
		case 1:
			w.exec(p)
		case 2:
			if !p.root || w.rng.IntN(4) == 0 {
				w.exit(p)
			}
		default:
			w.foreign(launchd)
		}
	}
	for p := w.pick(true); p != nil; p = w.pick(true) {
		w.exit(p)
	}
	for range 3 {
		w.probe(tracer, rootPid) // drain probes, on the recycled command pid
	}

	s = newESState(esTracer)
	for i, m := range w.stream {
		if i == noteAt {
			s.noteRoot(rootPid, uint64(boundary))
		}
		s.apply(m)
	}
	slices.Sort(w.want)
	return s, rootPid, w.want
}

// A randomized world that recycles pids, interleaves foreign processes and
// tracer probes on the command's pid, drops the root's fork in a third of
// the seeds and announces the root at a random point after the boundary.
// The tree must be exactly the command's images, the root's first.
func TestESRandomWorldTreeIsExact(t *testing.T) {
	for seed := range uint64(300) {
		s, rootPid, want := esRunWorld(seed)
		if err := s.refusal(); err != nil {
			t.Errorf("seed %d: %v", seed, err)
			continue
		}
		got := esRecs(s)
		if len(got) == 0 || !strings.HasPrefix(got[0], fmt.Sprintf("%d<-50 ", rootPid)) {
			t.Errorf("seed %d: first record is not the root: %v", seed, got)
			continue
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("seed %d: tree differs\n got  %v\n want %v", seed, got, want)
		}
	}
}
