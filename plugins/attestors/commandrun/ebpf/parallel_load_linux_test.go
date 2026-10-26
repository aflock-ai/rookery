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
	"errors"
	"slices"
	"sort"
	"testing"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/rlimit"
)

// Loading the embedded object's programs one after another cost 325 ms on
// tracebench-1 (7.0), 210 ms of it the verifier walking four fentry hooks
// that inline the mount-aware name walk (86,000 to 224,000 instructions
// each). The verifier runs per program, so programs load concurrently.

func TestPlanLoadShardsPutsEveryProgramInExactlyOneShard(t *testing.T) {
	names := []string{"a", "b", "c", "d", "e", "f", "g", "h", "heavy1", "heavy2"}
	heavy := map[string]bool{"heavy1": true, "heavy2": true}
	shards := planLoadShards(names, heavy, 3)

	var seen []string
	for _, s := range shards {
		if len(s) == 0 {
			t.Fatalf("empty shard in %v", shards)
		}
		seen = append(seen, s...)
	}
	sort.Strings(seen)
	want := slices.Clone(names)
	sort.Strings(want)
	if !slices.Equal(seen, want) {
		t.Fatalf("shards cover %v, want %v", seen, want)
	}
}

func TestPlanLoadShardsLoadsEachHeavyProgramAlone(t *testing.T) {
	heavy := map[string]bool{"h1": true, "h2": true, "h3": true}
	shards := planLoadShards([]string{"a", "b", "h1", "h2", "h3", "c"}, heavy, 2)
	for _, s := range shards {
		for _, n := range s {
			if heavy[n] && len(s) != 1 {
				t.Fatalf("heavy %s shares a shard: %v", n, s)
			}
		}
	}
	light := 0
	for _, s := range shards {
		if !heavy[s[0]] {
			light++
		}
	}
	if light != 2 {
		t.Fatalf("%d light shards, want 2: %v", light, shards)
	}
}

func TestPlanLoadShardsIsDeterministicAndHandlesTheEdges(t *testing.T) {
	a := planLoadShards([]string{"z", "y", "x", "w"}, nil, 2)
	b := planLoadShards([]string{"w", "x", "y", "z"}, nil, 2)
	if !slices.EqualFunc(a, b, slices.Equal[[]string]) {
		t.Fatalf("plan depends on input order: %v vs %v", a, b)
	}
	if got := planLoadShards(nil, nil, 3); len(got) != 0 {
		t.Fatalf("no programs planned %v", got)
	}
	if got := planLoadShards([]string{"only"}, nil, 0); len(got) != 1 {
		t.Fatalf("light=0 must still load the programs, got %v", got)
	}
	if got := planLoadShards([]string{"a", "b"}, nil, 5); len(got) != 2 {
		t.Fatalf("more light shards than programs: %v", got)
	}
}

// tinySpec has two kprobe programs that both read one map, so a shard that
// loaded its own copy of the map instead of sharing it is visible.
func tinySpec(bad bool) *cebpf.CollectionSpec {
	prog := func(ret bool) *cebpf.ProgramSpec {
		ins := asm.Instructions{
			asm.LoadMapPtr(asm.R1, 0).WithReference("shared"),
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		}
		if !ret {
			// Reads R0 before anything wrote it: the verifier refuses.
			ins = asm.Instructions{asm.Mov.Reg(asm.R1, asm.R0), asm.Return()}
		}
		return &cebpf.ProgramSpec{Type: cebpf.Kprobe, License: "GPL", Instructions: ins}
	}
	return &cebpf.CollectionSpec{
		Maps: map[string]*cebpf.MapSpec{"shared": {Type: cebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1}},
		Programs: map[string]*cebpf.ProgramSpec{
			"p1": prog(true), "p2": prog(true), "p3": prog(!bad), "p4": prog(true),
		},
	}
}

// requireBPF skips (or fails, where the ring says it must run) unless this
// process may load BPF, and lifts the memlock limit as Open does. The limit is
// process-wide, so a test that loads before any other has run in the process
// (the merge-queue ring runs it first) fails with "operation not permitted"
// unless it lifts the limit itself.
func requireBPF(t *testing.T) (hasCaps bool, capEff string) {
	t.Helper()
	hasCaps, capEff = bpfLoadCapabilities()
	if !hasCaps {
		skipOrFailUnprivileged(t, "runner lacks CAP_SYS_ADMIN and CAP_BPF+CAP_PERFMON ("+capEff+")")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		skipOrFailUnprivileged(t, "cannot raise the memlock limit here: "+err.Error())
	}
	return hasCaps, capEff
}

func TestParallelLoadSharesOneCopyOfEachMap(t *testing.T) {
	requireBPF(t)
	coll, err := newCollectionParallel(tinySpec(false), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer coll.Close()
	if len(coll.Programs) != 4 || len(coll.Maps) != 1 {
		t.Fatalf("got %d programs and %d maps, want 4 and 1", len(coll.Programs), len(coll.Maps))
	}
	info, err := coll.Maps["shared"].Info()
	if err != nil {
		t.Fatal(err)
	}
	mapID, _ := info.ID()
	for name, p := range coll.Programs {
		pi, err := p.Info()
		if err != nil {
			t.Fatal(err)
		}
		ids, ok := pi.MapIDs()
		if !ok || !slices.Contains(ids, mapID) || len(ids) != 1 {
			t.Fatalf("program %s uses maps %v (ok=%v); every program must use the collection's own map %d", name, ids, ok, mapID)
		}
	}
}

func TestParallelLoadReportsTheVerifierRejection(t *testing.T) {
	requireBPF(t)
	coll, err := newCollectionParallel(tinySpec(true), nil)
	if err == nil {
		coll.Close()
		t.Fatal("a program the verifier rejects loaded")
	}
	var ve *cebpf.VerifierError
	if !errors.As(err, &ve) {
		t.Fatalf("the verifier's error is lost (%T): %v", err, err)
	}
}

// The real object, through the real kernel BTF, with every program loaded
// concurrently: the same programs and maps as the in-line load, each program
// on the collection's own maps. Run it with -race: the BTF decoder is the part
// that is unsafe to share between loads.
func TestParallelLoadOfTheEmbeddedObjectMatchesTheInlineLoad(t *testing.T) {
	hasCaps, capEff := requireBPF(t)
	inline, err := cebpf.NewCollection(embeddedObjectSpec(t))
	if fail, reason := embeddedLoadVerdict(err, hasCaps); fail {
		t.Fatalf("the inline load fails (%s): %s", capEff, verboseErr(err))
	} else if reason != "" {
		skipOrFailUnprivileged(t, reason)
	}
	defer inline.Close()

	prefetch := startLoadPrefetch()
	par, err := newCollectionParallel(embeddedObjectSpec(t), prefetch)
	if err != nil {
		t.Fatalf("the parallel load fails where the inline one does not: %s", verboseErr(err))
	}
	defer par.Close()

	names := func(c *cebpf.Collection) (progs, maps []string) {
		for n := range c.Programs {
			progs = append(progs, n)
		}
		for n := range c.Maps {
			maps = append(maps, n)
		}
		sort.Strings(progs)
		sort.Strings(maps)
		return
	}
	ip, im := names(inline)
	pp, pm := names(par)
	if !slices.Equal(ip, pp) || !slices.Equal(im, pm) {
		t.Fatalf("parallel load differs from inline:\nprograms %v vs %v\nmaps %v vs %v", pp, ip, pm, im)
	}

	own := map[cebpf.MapID]bool{}
	for _, m := range par.Maps {
		info, err := m.Info()
		if err != nil {
			t.Fatal(err)
		}
		id, _ := info.ID()
		own[id] = true
	}
	for name, p := range par.Programs {
		pi, err := p.Info()
		if err != nil {
			t.Fatal(err)
		}
		ids, _ := pi.MapIDs()
		for _, id := range ids {
			if !own[id] {
				t.Fatalf("program %s uses map %d, which is not one of the collection's maps", name, id)
			}
		}
	}

	if got, want := prefetch.MountLockAddr(), kallsymsAddr("/proc/kallsyms", KnameMountLockSymbol); got != want {
		t.Fatalf("prefetched mount_lock address %#x, direct read %#x", got, want)
	}
}
