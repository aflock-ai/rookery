// Copyright 2026 The Rookery Contributors
// SPDX-License-Identifier: Apache-2.0

package main

// Item (e): every function the embedded object attaches to (fentry, fexit,
// kprobe, LSM), and where the running kernel has it: vmlinux, a module, or
// absent. A pinned link on a module function holds that module.

import (
	"bufio"
	"flag"
	"os"
	"sort"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

type target struct {
	Symbol   string   `json:"symbol"`
	Programs []string `json:"programs"`
	Kinds    []string `json:"kinds"`
	Where    string   `json:"where"`
}

func cmdTargets(args []string) error {
	fs := flag.NewFlagSet("targets", flag.ExitOnError)
	obj := fs.String("obj", "openat_kprobe_x86.bpf.o", "object")
	out := fs.String("out", "", "output")
	_ = fs.Parse(args)
	spec, err := loadObjSpec(*obj)
	if err != nil {
		return err
	}
	bySym := map[string]*target{}
	var tracepoints []string
	for _, n := range sortedProgs(spec) {
		ps := spec.Programs[n]
		kind := ps.Type.String() + "/" + ps.AttachType.String()
		switch ps.Type {
		case ebpf.Kprobe, ebpf.Tracing, ebpf.LSM:
		default:
			if ps.AttachTo != "" {
				tracepoints = append(tracepoints, kind+":"+ps.AttachTo+" ("+n+")")
			}
			continue
		}
		sym := ps.AttachTo
		if ps.Type == ebpf.LSM {
			sym = "bpf_lsm_" + sym
		}
		if sym == "" {
			sym = "(section " + ps.SectionName + ")"
		}
		t := bySym[sym]
		if t == nil {
			t = &target{Symbol: sym}
			bySym[sym] = t
		}
		t.Programs = append(t.Programs, n)
		t.Kinds = append(t.Kinds, kind)
	}
	// Kernel side: vmlinux BTF, module BTF, and kallsyms' module column.
	kernel, kerr := btf.LoadKernelSpec()
	modules := map[string]*btf.Spec{}
	if ents, err := os.ReadDir("/sys/kernel/btf"); err == nil {
		for _, e := range ents {
			if e.Name() != "vmlinux" {
				if s, err := btf.LoadKernelModuleSpec(e.Name()); err == nil {
					modules[e.Name()] = s
				}
			}
		}
	}
	kallsymsMod := map[string]string{}
	if f, err := os.Open("/proc/kallsyms"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fl := strings.Fields(sc.Text())
			if len(fl) >= 4 {
				kallsymsMod[fl[2]] = strings.Trim(fl[3], "[]")
			} else if len(fl) == 3 {
				if _, ok := kallsymsMod[fl[2]]; !ok {
					kallsymsMod[fl[2]] = ""
				}
			}
		}
		f.Close()
	}
	var list []*target
	moduleTargets := []string{}
	for _, t := range bySym {
		var fn *btf.Func
		switch {
		case kerr == nil && kernel.TypeByName(t.Symbol, &fn) == nil:
			t.Where = "vmlinux"
		default:
			t.Where = "absent"
			for m, s := range modules {
				if s.TypeByName(t.Symbol, &fn) == nil {
					t.Where = "module:" + m
				}
			}
			if t.Where == "absent" {
				if m, ok := kallsymsMod[t.Symbol]; ok {
					if m == "" {
						t.Where = "vmlinux (kallsyms, no BTF func)"
					} else {
						t.Where = "module:" + m + " (kallsyms)"
					}
				}
			}
		}
		if strings.HasPrefix(t.Where, "module:") {
			moduleTargets = append(moduleTargets, t.Symbol+" "+t.Where)
		}
		list = append(list, t)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Symbol < list[j].Symbol })
	modNames := []string{}
	for m := range modules {
		modNames = append(modNames, m)
	}
	sort.Strings(modNames)
	return writeJSON(*out, map[string]any{"function_targets": list, "module_targets": moduleTargets,
		"tracepoints": tracepoints, "module_btf": modNames})
}
