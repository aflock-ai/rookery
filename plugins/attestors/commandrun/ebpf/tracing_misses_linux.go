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
	"os"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// countedProg is an attached program whose skipped runs ProbesMissed reads:
// the kernel's per-program recursion_misses, plus the link's own missed
// count for a kprobe or kprobe session (a hit while another kprobe handler
// ran on the CPU, or no room on the task's function-graph stack). label is
// its ProbeEventsMissedBy key.
type countedProg struct {
	label string
	prog  *ebpf.Program
	link  link.Link // nil: only the program's count is read
}

// countProg registers an attached program whose misses ProbesMissed reads.
// label is tracing:<section> for a trampoline, tracepoint or twin program,
// or the kprobe loop's entry:/return:<symbol>, whose link count ProbesMissed
// already reads, so its link is not passed again.
func (c *Consumer) countProg(label string, prog *ebpf.Program, l link.Link) {
	if prog != nil {
		c.counted = append(c.counted, countedProg{label: label, prog: prog, link: l})
	}
}

// countedMisses adds every registered program's skipped runs to m. Each one
// is a run the tracer's program never made: an event lost, a mark never set,
// a count never taken. The kernel does not say whose run it was, so every
// miss is declared (probe-events-missed), whether or not the skipped run was
// the build's.
func (c *Consumer) countedMisses(m *ProbeMisses) {
	linkInfo := probeMissedFromLinkInfo()
	for _, p := range c.counted {
		if !versionReportsRecursionMisses(c.kver) {
			m.ReturnsUnmeasured++
			continue
		}
		n, err := progRecursionMisses(p.prog)
		if err != nil {
			m.ReturnsUnmeasured++
			continue
		}
		if p.link != nil {
			ln, ok := twinLinkMissed(p.link, linkInfo)
			if !ok {
				m.ReturnsUnmeasured++
				continue
			}
			n += ln
		}
		m.Missed += n
		m.addBy(p.label, n)
	}
}

// progRecursionMisses reads a program's recursion_misses. A variable so a test can
// fake the kernel.
var progRecursionMisses = func(p *ebpf.Program) (uint64, error) {
	st, err := p.Stats()
	if err != nil {
		return 0, err
	}
	return st.RecursionMisses, nil
}

// twinLinkMissed is a kprobe or kprobe-multi link's missed count.
var twinLinkMissed = func(l link.Link, linkInfo bool) (uint64, bool) {
	if n, _, ok := linkMissed(l, linkInfo); ok {
		return n, true
	}
	info, err := l.Info()
	if err != nil {
		return 0, false
	}
	if km := info.KprobeMulti(); km != nil {
		return km.Missed, true
	}
	return 0, false
}

// tracingTwin is the program that replaces a trampoline program on a kernel
// that can preempt one (TracingPreemption): a kprobe for an entry hook, a
// kprobe session (entry and return through fprobe, preemption off in both)
// for an exit hook. target is the kernel function.
type tracingTwin struct {
	prog, target, kind string
}

const (
	twinKprobe  = "kprobe"
	twinSession = "kprobe.session"
)

// tracingTwins are the twins outside the born ledger (bornKprobeTwins), by
// the trampoline program they replace. The fork and path-identity programs
// have none: they hand the child task or a path to helpers only a tracing
// program may call, so their misses are counted instead. The exec
// tracepoint's twin is a kprobe on finalize_exec, which is handed the same
// binprm its image identity reads (#16258, #16703).
var tracingTwins = map[string]tracingTwin{
	execTracepointProgram:           {"kprobe_finalize_exec", "finalize_exec", twinKprobe},
	"fexit_vfs_write":               {"ksession_vfs_write", "vfs_write", twinSession},
	"fexit_vfs_writev":              {"ksession_vfs_writev", "vfs_writev", twinSession},
	"fexit_vfs_copy_file_range":     {"ksession_vfs_copy_file_range", "vfs_copy_file_range", twinSession},
	"fexit_do_splice_direct":        {"ksession_do_splice_direct", "do_splice_direct", twinSession},
	"fexit_do_splice":               {"ksession_do_splice", "do_splice", twinSession},
	"fexit_vfs_fallocate":           {"ksession_vfs_fallocate", "vfs_fallocate", twinSession},
	"fentry_falloc_lock_modified":   {"kprobe_falloc_lock_modified", "file_modified", twinKprobe},
	"fentry_falloc_lock_newsize":    {"kprobe_falloc_lock_newsize", "inode_newsize_ok", twinKprobe},
	"fexit_do_truncate":             {"ksession_do_truncate", "do_truncate", twinSession},
	"fentry_notify_change":          {"kprobe_notify_change", "notify_change", twinKprobe},
	"fexit_vfs_clone_file_range":    {"ksession_vfs_clone_file_range", "vfs_clone_file_range", twinSession},
	"fexit_vfs_iter_write":          {"ksession_vfs_iter_write", "vfs_iter_write", twinSession},
	"fexit_backing_file_write_iter": {"ksession_backing_file_write_iter", "backing_file_write_iter", twinSession},
	"fexit_vfs_open_witness":        {"ksession_vfs_open_witness", "vfs_open", twinSession},
	"fexit_finish_open_witness":     {"ksession_finish_open_witness", "finish_open", twinSession},
	"fentry___fput":                 {"kprobe___fput", "__fput", twinKprobe},
}

// kretprobeTwins are kprobe sessions that replace a kretprobe of the kprobe
// loop where the kernel has them: a kretprobe takes its return instance from
// a pool every in-flight call on the host shares, and calls parked in the
// kernel drain it. Pruned, dropped and grouped with the other sessions.
var kretprobeTwins = map[string]string{
	"kretprobe_mmap_x64":   "ksession_mmap_x64",
	"kretprobe_mmap_arm64": "ksession_mmap_arm64",
}

// pruneTwins deletes the twins this kernel cannot load or has no use for: a
// twin whose original was pruned (its target is not in this kernel), and
// every kprobe session where the session kfuncs do not take the context,
// as they do from 7.0 (before 6.10 they do not exist).
func pruneTwins(spec *ebpf.CollectionSpec, funcArgs func(string) (int, bool)) {
	n, ok := funcArgs("bpf_session_cookie")
	sessions := ok && n == 1
	for orig, t := range tracingTwins {
		if _, kept := spec.Programs[orig]; !kept || (t.kind == twinSession && !sessions) {
			delete(spec.Programs, t.prog)
		}
	}
	for orig, twin := range kretprobeTwins {
		if _, kept := spec.Programs[orig]; !kept || !sessions {
			delete(spec.Programs, twin)
		}
	}
}

// attachTracing attaches the trampoline program name, or its twin when this
// kernel can preempt a trampoline program and the twin loaded, and registers
// whichever attached for ProbesMissed. A twin that will not attach falls back
// to the trampoline program, whose misses are counted the same way.
func (c *Consumer) attachTracing(coll *ebpf.Collection, name string) (link.Link, error) {
	l, _, err := c.attachTracingTwin(coll, name)
	return l, err
}

// attachTracingTwin is attachTracing, also saying whether the twin attached.
func (c *Consumer) attachTracingTwin(coll *ebpf.Collection, name string) (link.Link, bool, error) {
	if t, ok := tracingTwins[name]; ok && c.preempt.Preemptible {
		if prog, ok := coll.Programs[t.prog]; ok {
			var l link.Link
			var err error
			label := "tracing:" + t.kind + "/" + t.target
			if t.kind == twinSession {
				l, err = link.KprobeMulti(prog, link.KprobeMultiOptions{Symbols: []string{t.target}, Session: true})
			} else {
				l, err = link.Kprobe(t.target, prog, nil)
			}
			if err == nil {
				c.countProg(label, prog, l)
				return l, true, nil
			}
			fmt.Fprintf(os.Stderr, "cilock-ebpf: %s attach failed (%s); %s stays a trampoline program, whose skipped runs are counted\n",
				strings.TrimPrefix(label, "tracing:"), verboseErr(err), name)
		}
	}
	prog, ok := coll.Programs[name]
	if !ok {
		return nil, false, fmt.Errorf("program %s is not in the BPF object", name)
	}
	l, err := c.attachTracingProg(prog)
	if err != nil {
		return nil, false, err
	}
	c.countProg("tracing:"+tracingSection(name), prog, nil)
	return l, false, nil
}

// tracingSection is a program's section-style name: fexit_vfs_write ->
// fexit/vfs_write, tp_btf_sched_switch -> tp_btf/sched_switch.
func tracingSection(name string) string {
	for _, p := range []string{"fentry_", "fexit_", "tp_btf_", "raw_tp_"} {
		if rest, ok := strings.CutPrefix(name, p); ok {
			return strings.TrimSuffix(p, "_") + "/" + rest
		}
	}
	return name
}
