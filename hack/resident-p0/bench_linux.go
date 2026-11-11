// Copyright 2026 The Rookery Contributors
// SPDX-License-Identifier: Apache-2.0

package main

// Item (c): cost per event of the map-in-map ring lookup and of the per-bit
// emit loop, from the kernel's own per-program counters (BPF_ENABLE_STATS
// run_time_ns / run_cnt). Each variant is a fentry on __task_pid_nr_ns, which
// getppid(2) reaches; this process drives it in a tight loop and the program
// filters on this tgid. Variants are interleaved over rounds.
//
// Two submit modes, because cilock submits with flags 0 (adaptive wakeup):
//   - "no_wakeup": flags 0 and nobody consumes during the measurement, so the
//     consumer is never caught up and no wakeup fires. Pure reserve+commit.
//   - "force_wakeup": BPF_RB_FORCE_WAKEUP on every record, the cost when the
//     reader is always caught up (an idle, fast consumer).
// Rings are drained between measurements, never concurrently, and each
// measurement is small enough (n * 72 bytes) to fit a ring without a drop.

import (
	"encoding/binary"
	"flag"
	"fmt"
	"math/bits"
	"os"
	"runtime"
	"sort"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

type benchVariant struct {
	Name string
	Prog string
	Mask uint64
}

var benchVariants = []benchVariant{
	{"filter_only", "p0_b_filter", 0},
	{"direct_ring", "p0_b_direct", 0},
	{"map_in_map_slot0", "p0_b_mim", 1},
	{"loop_1bit_slot0", "p0_b_loop", 1},
	{"loop_1bit_slot63", "p0_b_loop", 1 << 63},
	{"loop_2bits", "p0_b_loop", 0x3},
	{"loop_4bits", "p0_b_loop", 0xf},
	{"loop_8bits", "p0_b_loop", 0xff},
	{"loop_16bits", "p0_b_loop", 0xffff},
	{"loop_64bits", "p0_b_loop", ^uint64(0)},
}

type benchResult struct {
	Mode      string    `json:"mode"`
	Variant   string    `json:"variant"`
	Bits      int       `json:"bits"`
	NsPerRun  []float64 `json:"ns_per_run"`
	Median    float64   `json:"median_ns"`
	P10       float64   `json:"p10_ns"`
	P90       float64   `json:"p90_ns"`
	Drops     uint64    `json:"drops"`
	RunCounts []uint64  `json:"run_counts"`
}

func cmdBench(args []string) error {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	out := fs.String("out", "", "output")
	n := fs.Int("n", 50000, "syscalls per measurement")
	rounds := fs.Int("rounds", 11, "interleaved rounds")
	_ = fs.Parse(args)
	if err := rlimit.RemoveMemlock(); err != nil {
		return err
	}
	stats, err := ebpf.EnableStats(uint32(unix.BPF_STATS_RUN_TIME))
	if err != nil {
		return fmt.Errorf("enable stats: %w", err)
	}
	defer stats.Close()
	const ringSz = 4 << 20
	if *n*(recordBytes+8) > ringSz {
		return fmt.Errorf("n=%d does not fit a %d-byte ring", *n, ringSz)
	}
	// The syscall wrappers are not fentry targets on 6.1 (measured).
	at := "__task_pid_nr_ns"
	progs := map[string]*ebpf.ProgramSpec{
		"p0_b_filter": tracingSpec("p0_b_filter", ebpf.AttachTraceFEntry, at, benchFilterOnly()),
	}
	modes := map[string]int32{"no_wakeup": 0, "force_wakeup": 2}
	for mode, fl := range modes {
		s := "_" + mode[:2]
		progs["p0_b_direct"+s] = tracingSpec("p0_b_direct"+s, ebpf.AttachTraceFEntry, at, benchDirect(fl))
		progs["p0_b_mim"+s] = tracingSpec("p0_b_mim"+s, ebpf.AttachTraceFEntry, at, benchMapInMap(fl))
		progs["p0_b_loop"+s] = tracingSpec("p0_b_loop"+s, ebpf.AttachTraceFEntry, at, benchMaskLoop(fl))
	}
	coll, err := ebpf.NewCollection(&ebpf.CollectionSpec{Maps: sessionMaps(ringSz), Programs: progs})
	if err != nil {
		return fmt.Errorf("load bench: %s", firstLine(err.Error()))
	}
	defer coll.Close()
	var rings []*ring
	for s := 0; s < maxSessions; s++ {
		m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.RingBuf, MaxEntries: ringSz})
		if err != nil {
			return err
		}
		if err := coll.Maps["session_rings"].Put(uint32(s), m); err != nil {
			return err
		}
		r, err := openRing(m.FD(), ringSz)
		if err != nil {
			return err
		}
		rings = append(rings, r)
	}
	dr, err := openRing(coll.Maps["direct_ring"].FD(), ringSz)
	if err != nil {
		return err
	}
	rings = append(rings, dr)
	drain := func() {
		for _, r := range rings {
			r.skipAll()
		}
	}
	totalDrops := func() uint64 {
		var sum uint64
		var per []uint64
		for s := 0; s < maxSessions; s++ {
			if coll.Maps["session_drops"].Lookup(uint32(s), &per) == nil {
				for _, d := range per {
					sum += d
				}
			}
		}
		return sum
	}

	runtime.LockOSThread()
	pid := uint32(os.Getpid())
	type key struct{ mode, variant string }
	res := map[key]*benchResult{}
	var order []key
	for _, mode := range []string{"no_wakeup", "force_wakeup"} {
		for _, v := range benchVariants {
			if v.Name == "filter_only" && mode == "force_wakeup" {
				continue
			}
			k := key{mode, v.Name}
			res[k] = &benchResult{Mode: mode, Variant: v.Name, Bits: bits.OnesCount64(v.Mask)}
			order = append(order, k)
		}
	}
	vByName := map[string]benchVariant{}
	for _, v := range benchVariants {
		vByName[v.Name] = v
	}
	cfg := make([]byte, cfgValueSize)
	for r := 0; r < *rounds; r++ {
		for j := range order {
			k := order[(j+r)%len(order)] // rotate start each round
			v := vByName[k.variant]
			pname := v.Prog
			if v.Name != "filter_only" {
				pname += "_" + k.mode[:2]
			}
			binary.LittleEndian.PutUint32(cfg[0:], pid)
			binary.LittleEndian.PutUint32(cfg[4:], 1)
			binary.LittleEndian.PutUint64(cfg[8:], v.Mask)
			if err := coll.Maps["session_cfg"].Put(uint32(0), cfg); err != nil {
				return err
			}
			drain()
			d0 := totalDrops()
			prog := coll.Programs[pname]
			l, err := link.AttachTracing(link.TracingOptions{Program: prog})
			if err != nil {
				return fmt.Errorf("attach %s: %w", pname, err)
			}
			before, err := prog.Stats()
			if err != nil {
				return fmt.Errorf("stats: %w", err)
			}
			for i := 0; i < *n; i++ {
				_, _, _ = syscall.RawSyscall(syscall.SYS_GETPPID, 0, 0, 0)
			}
			after, err := prog.Stats()
			if err != nil {
				return fmt.Errorf("stats: %w", err)
			}
			l.Close()
			br := res[k]
			br.Drops += totalDrops() - d0
			if c := after.RunCount - before.RunCount; c > 0 {
				br.NsPerRun = append(br.NsPerRun, float64(after.Runtime-before.Runtime)/float64(c))
				br.RunCounts = append(br.RunCounts, c)
			}
		}
	}
	var list []*benchResult
	for _, k := range order {
		br := res[k]
		x := append([]float64(nil), br.NsPerRun...)
		sort.Float64s(x)
		if len(x) > 0 {
			br.Median, br.P10, br.P90 = x[len(x)/2], x[len(x)/10], x[len(x)*9/10]
		}
		list = append(list, br)
	}
	return writeJSON(*out, map[string]any{"n_per_measurement": *n, "rounds": *rounds,
		"record_bytes": recordBytes, "ring_bytes": ringSz, "attach_to": at, "results": list})
}
