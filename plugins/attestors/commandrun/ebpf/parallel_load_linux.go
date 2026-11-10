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
	"runtime"
	"slices"
	"sort"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

// heavyPrograms are the programs whose verification dominates the load: the
// five fentry/security_path_* hooks inline the mount-aware name walk, and the
// verifier walks its loops for 86,000 (unlink, rmdir, chmod, link) to 224,000
// (rename, which walks two names) instructions, 30 to 90 ms apiece on 7.0.
// Each is loaded on its own so the rest do not wait behind it. They are
// exactly the knameHooks (kname_variant_linux.go), so the set is built from
// that list rather than kept as a second copy that can drift from it.
var heavyPrograms = func() map[string]bool {
	m := make(map[string]bool, len(knameHooks))
	for _, h := range knameHooks {
		m[h] = true
	}
	return m
}()

// loadPrefetch starts the slow reads a load needs but does not depend on the
// programs for, so they run beside the work in front of the load instead of in
// line behind it: /proc/kallsyms (the kernel formats 250,000 lines on read,
// about 80 ms) and, for each heavy program, the kernel BTF decode its load
// starts with (it sorts 150,000 names, 20 to 40 ms, and the heavy programs'
// verification, which follows it, is what the whole load waits for).
type loadPrefetch struct {
	mountLock chan uint64
	mountOnce sync.Once
	mount     uint64

	// simpleDname is simple_dname's address (the open hook's kprobe names
	// alloc_file_pseudo files by it), read beside mount_lock.
	simpleDname chan uint64
	dnameOnce   sync.Once
	dname       uint64

	// caches holds the BTF cache of each heavy program's load. A cache is
	// used by one load only: one decoder shared between concurrent loads is
	// not safe.
	caches map[string]*btf.Cache
}

func startLoadPrefetch() *loadPrefetch {
	p := &loadPrefetch{mountLock: make(chan uint64, 1), simpleDname: make(chan uint64, 1),
		caches: make(map[string]*btf.Cache, len(heavyPrograms))}
	// kallsyms shows addresses only to an opener with CAP_SYSLOG (or a
	// lenient kptr_restrict), so these run privileged. Each channel gets its
	// answer whatever the hook did: an address it could not read is 0, the
	// "cannot be found" answer the load already handles.
	go func() {
		p.mountLock <- privilegedAddr(func() uint64 { return kallsymsAddr("/proc/kallsyms", KnameMountLockSymbol) })
	}()
	go func() {
		p.simpleDname <- privilegedAddr(func() uint64 { return kallsymsTextAddr("/proc/kallsyms", KnameSimpleDnameSymbol) })
	}()
	for name := range heavyPrograms {
		c := btf.NewCache()
		p.caches[name] = c
		go func() { _, _ = c.Kernel() }() // the load finds it decoded, or an error it reports as before
	}
	return p
}

// MountLockAddr is mount_lock's address, 0 when it cannot be found.
func (p *loadPrefetch) MountLockAddr() uint64 {
	p.mountOnce.Do(func() { p.mount = <-p.mountLock })
	return p.mount
}

// SimpleDnameAddr is simple_dname's address, 0 when it cannot be found.
func (p *loadPrefetch) SimpleDnameAddr() uint64 {
	p.dnameOnce.Do(func() { p.dname = <-p.simpleDname })
	return p.dname
}

// cacheFor is the BTF cache for the load of group: the warmed one of a heavy
// program, a fresh one otherwise. A nil prefetch gives fresh ones.
func (p *loadPrefetch) cacheFor(group []string) *btf.Cache {
	if p != nil && len(group) == 1 {
		if c := p.caches[group[0]]; c != nil {
			return c
		}
	}
	return btf.NewCache()
}

// planLoadShards splits program names into groups that load concurrently:
// each heavy program alone, the others spread over at most light groups.
// Sorted input makes the plan the same for the same object.
func planLoadShards(programs []string, heavy map[string]bool, light int) [][]string {
	names := slices.Clone(programs)
	sort.Strings(names)
	var shards [][]string
	var rest []string
	for _, n := range names {
		if heavy[n] {
			shards = append(shards, []string{n})
		} else {
			rest = append(rest, n)
		}
	}
	light = max(1, min(light, len(rest)))
	groups := make([][]string, light)
	for i, n := range rest {
		groups[i%light] = append(groups[i%light], n)
	}
	for _, g := range groups {
		if len(g) > 0 {
			shards = append(shards, g)
		}
	}
	return shards
}

// lightShardCount is how many concurrent loads the ordinary programs share:
// each also decodes its own objects' BTF, so on a small machine fewer.
func lightShardCount() int { return max(1, min(3, runtime.NumCPU()/2)) }

// newCollectionParallel is ebpf.NewCollection with the programs verified
// concurrently. The maps are created once, then every shard loads its programs
// against clones of those maps, so programs share state exactly as in one
// collection. Each shard has a BTF cache of its own (prefetch may have warmed
// it), because one decoder shared between concurrent loads is not safe. The
// result owns the maps and programs as NewCollection's does.
func newCollectionParallel(spec *ebpf.CollectionSpec, prefetch *loadPrefetch) (*ebpf.Collection, error) {
	base, err := ebpf.NewCollectionWithOptions(&ebpf.CollectionSpec{
		Maps:      spec.Maps,
		Variables: spec.Variables,
		Types:     spec.Types,
		Programs:  map[string]*ebpf.ProgramSpec{},
		ByteOrder: spec.ByteOrder,
	}, ebpf.CollectionOptions{})
	if err != nil {
		return nil, err
	}

	var names []string
	for name, ps := range spec.Programs {
		if ps.Type != ebpf.UnspecifiedProgram { // NewCollection skips these too
			names = append(names, name)
		}
	}
	shards := planLoadShards(names, heavyPrograms, lightShardCount())
	loaded := make([]*ebpf.Collection, len(shards))
	errs := make([]error, len(shards))
	var wg sync.WaitGroup
	for i, group := range shards {
		wg.Add(1)
		go func() {
			// Done outside the hook: a hook that fails before calling the
			// load still ends the wait, and its error is the shard's.
			defer wg.Done()
			errs[i] = Privileged(func() (err error) {
				progs := make(map[string]*ebpf.ProgramSpec, len(group))
				for _, n := range group {
					progs[n] = spec.Programs[n]
				}
				opts := ebpf.CollectionOptions{MapReplacements: base.Maps, Cache: prefetch.cacheFor(group)}
				loaded[i], err = ebpf.NewCollectionWithOptions(&ebpf.CollectionSpec{
					Maps:      spec.Maps,
					Types:     spec.Types,
					Programs:  progs,
					ByteOrder: spec.ByteOrder,
				}, opts)
				return err
			})
		}()
	}
	wg.Wait()

	out := &ebpf.Collection{Programs: map[string]*ebpf.Program{}, Maps: base.Maps, Variables: base.Variables}
	var firstErr error
	for i, c := range loaded {
		if errs[i] != nil && firstErr == nil {
			firstErr = fmt.Errorf("load %v: %w", shards[i], errs[i])
		}
		if c == nil {
			continue
		}
		for n, p := range c.Programs {
			out.Programs[n] = p
		}
		for _, m := range c.Maps { // the shard's clones of base.Maps
			_ = m.Close()
		}
	}
	if firstErr != nil {
		out.Close()
		return nil, firstErr
	}
	return out, nil
}
