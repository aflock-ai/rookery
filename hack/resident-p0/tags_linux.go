// Copyright 2026 The Rookery Contributors
// SPDX-License-Identifier: Apache-2.0

package main

// Item (a): the kernel's tag for each program of the embedded object, against
// the tag a process with no capabilities computes from the same ELF and
// /sys/kernel/btf. cilock does not rewrite program instructions before load
// (it selects, prunes and sizes maps), so each program is loaded on its own
// from the unmodified spec.

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // the kernel's tag algorithm up to 6.18
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

type kernelTag struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Attach  string `json:"attach_to,omitempty"`
	Tag     string `json:"kernel_tag,omitempty"`
	ID      uint32 `json:"id,omitempty"`
	LoadErr string `json:"load_err,omitempty"`
}

func loadObjSpec(path string) (*ebpf.CollectionSpec, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ebpf.LoadCollectionSpecFromReader(bytes.NewReader(b))
}

func unameVersionCode() uint32 {
	var u unix.Utsname
	if unix.Uname(&u) != nil {
		return 0
	}
	rel := unix.ByteSliceToString(u.Release[:])
	var a, b, c int
	_, _ = fmt.Sscanf(rel, "%d.%d.%d", &a, &b, &c)
	if c > 255 {
		c = 255
	}
	return uint32(a<<16 | b<<8 | c)
}

// cmdTagsRoot loads every program of the object individually (as root).
func cmdTagsRoot(args []string) error {
	fs := flag.NewFlagSet("tags-root", flag.ExitOnError)
	obj := fs.String("obj", "openat_kprobe_x86.bpf.o", "object")
	out := fs.String("out", "", "output")
	_ = fs.Parse(args)
	if err := rlimit.RemoveMemlock(); err != nil {
		return err
	}
	spec, err := loadObjSpec(*obj)
	if err != nil {
		return err
	}
	// Map sizes do not enter a program's tag; shrink the large ones so 200
	// loads fit a small VM.
	for _, m := range spec.Maps {
		if m.Type == ebpf.RingBuf && m.MaxEntries > 1<<20 {
			m.MaxEntries = 1 << 20
		}
	}
	base, err := ebpf.NewCollectionWithOptions(&ebpf.CollectionSpec{Maps: spec.Maps, Variables: spec.Variables,
		Types: spec.Types, Programs: map[string]*ebpf.ProgramSpec{}, ByteOrder: spec.ByteOrder}, ebpf.CollectionOptions{})
	if err != nil {
		return fmt.Errorf("maps: %w", err)
	}
	defer base.Close()
	kv := unameVersionCode()
	var res []kernelTag
	for _, name := range sortedProgs(spec) {
		ps := spec.Programs[name]
		kt := kernelTag{Name: name, Type: ps.Type.String(), Attach: ps.AttachTo}
		if ps.Type == ebpf.Kprobe {
			ps.KernelVersion = kv
		}
		coll, err := ebpf.NewCollectionWithOptions(&ebpf.CollectionSpec{Maps: spec.Maps, Types: spec.Types,
			Programs: map[string]*ebpf.ProgramSpec{name: ps}, ByteOrder: spec.ByteOrder},
			ebpf.CollectionOptions{MapReplacements: base.Maps})
		if err != nil {
			kt.LoadErr = firstLine(err.Error())
		} else {
			if info, err := coll.Programs[name].Info(); err == nil {
				kt.Tag = info.Tag
				id, _ := info.ID()
				kt.ID = uint32(id)
			}
			coll.Close()
		}
		res = append(res, kt)
	}
	return writeJSON(*out, res)
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

func sortedProgs(spec *ebpf.CollectionSpec) []string {
	var names []string
	for n, ps := range spec.Programs {
		if ps.Type != ebpf.UnspecifiedProgram {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	return names
}

type offlineTag struct {
	Name       string `json:"name"`
	Stock      string `json:"stock_pre_core_sha1"`
	Sha1       string `json:"offline_sha1,omitempty"`
	Sha256     string `json:"offline_sha256,omitempty"`
	Relocs     int    `json:"core_relocations"`
	Kfuncs     int    `json:"kfunc_calls"`
	ProbeReads int    `json:"probe_read_rewrites"`
	Err        string `json:"err,omitempty"`
}

type offlineReport struct {
	Caps               map[string]string `json:"caps"`
	CiliumProbeReadErr string            `json:"cilium_feature_probe_probe_read_kernel"`
	BTFHasProbeRead    bool              `json:"vmlinux_btf_has_BPF_FUNC_probe_read_kernel"`
	Modules            []string          `json:"module_btf_targets"`
	Tags               []offlineTag      `json:"tags"`
}

// cmdTagsOffline computes each program's post-CO-RE tag with no bpf(2) call:
// only the ELF, /sys/kernel/btf/vmlinux and module BTF files, all world-
// readable. It replicates cilium/ebpf v0.22.0 newProgramWithOptions (prog.go
// 328-403) with exported pieces: applyRelocations via btf.CORERelocate,
// fixupProbeReadKernel decided from BTF instead of a privileged probe, and
// fixupKfuncs by BTF name lookup.
func cmdTagsOffline(args []string) error {
	fs := flag.NewFlagSet("tags-offline", flag.ExitOnError)
	obj := fs.String("obj", "openat_kprobe_x86.bpf.o", "object")
	out := fs.String("out", "", "output")
	_ = fs.Parse(args)
	rep := offlineReport{Caps: capsLine()}
	// What cilium/ebpf's own pipeline would decide here: its probe loads a
	// program, which a capability-less caller cannot do.
	if err := features.HaveProgramHelper(ebpf.Kprobe, asm.FnProbeReadKernel); err != nil {
		rep.CiliumProbeReadErr = err.Error()
	} else {
		rep.CiliumProbeReadErr = "nil (supported)"
	}
	spec, err := loadObjSpec(*obj)
	if err != nil {
		return err
	}
	kernel, err := btf.LoadKernelSpec()
	if err != nil {
		return fmt.Errorf("kernel btf: %w", err)
	}
	targets := []*btf.Spec{kernel}
	if ents, err := os.ReadDir("/sys/kernel/btf"); err == nil {
		for _, e := range ents {
			if e.Name() == "vmlinux" {
				continue
			}
			ms, err := btf.LoadKernelModuleSpec(e.Name())
			if err == nil {
				targets = append(targets, ms)
				rep.Modules = append(rep.Modules, e.Name())
			}
		}
	}
	rep.BTFHasProbeRead = btfHasEnumValue(kernel, "bpf_func_id", "BPF_FUNC_probe_read_kernel")
	for _, name := range sortedProgs(spec) {
		rep.Tags = append(rep.Tags, offlineOne(name, spec.Programs[name], targets, kernel, rep.BTFHasProbeRead))
	}
	return writeJSON(*out, rep)
}

func btfHasEnumValue(s *btf.Spec, enum, value string) bool {
	var e *btf.Enum
	if err := s.TypeByName(enum, &e); err != nil {
		return false
	}
	for _, v := range e.Values {
		if v.Name == value {
			return true
		}
	}
	return false
}

const kfuncCallPoisonBase = 0xdedc0de

func offlineOne(name string, ps *ebpf.ProgramSpec, targets []*btf.Spec, kernel *btf.Spec, haveProbeRead bool) offlineTag {
	ot := offlineTag{Name: name}
	stock := make(asm.Instructions, len(ps.Instructions))
	copy(stock, ps.Instructions)
	if raw, err := marshal(stock); err == nil {
		ot.Stock, _ = kernelTags(raw)
	}
	insns := make(asm.Instructions, len(ps.Instructions))
	copy(insns, ps.Instructions)
	// applyRelocations (linker.go:85-148)
	var relos []*btf.CORERelocation
	var reloInsns []*asm.Instruction
	iter := insns.Iterate()
	for iter.Next() {
		if r := btf.CORERelocationMetadata(iter.Ins); r != nil {
			relos = append(relos, r)
			reloInsns = append(reloInsns, iter.Ins)
		}
	}
	ot.Relocs = len(relos)
	if len(relos) > 0 {
		var b btf.Builder
		fixups, err := btf.CORERelocate(relos, targets, binary.LittleEndian, b.Add)
		if err != nil {
			ot.Err = "core: " + err.Error()
			return ot
		}
		for i, f := range fixups {
			if err := f.Apply(reloInsns[i]); err != nil {
				ot.Err = "apply: " + err.Error()
				return ot
			}
		}
	}
	for i := range insns {
		ins := &insns[i]
		// fixupProbeReadKernel (linker.go:377-393)
		if ins.IsBuiltinCall() && !haveProbeRead {
			switch asm.BuiltinFunc(ins.Constant) {
			case asm.FnProbeReadKernel, asm.FnProbeReadUser:
				ins.Constant = int64(asm.FnProbeRead)
				ot.ProbeReads++
			case asm.FnProbeReadKernelStr, asm.FnProbeReadUserStr:
				ins.Constant = int64(asm.FnProbeReadStr)
				ot.ProbeReads++
			}
		}
		// fixupKfuncs (linker.go:257-370), vmlinux kfuncs only.
		if ins.IsKfuncCall() {
			ot.Kfuncs++
			var fn *btf.Func
			if err := kernel.TypeByName(ins.Reference(), &fn); err == nil {
				id, err := kernel.TypeID(fn)
				if err != nil {
					ot.Err = "kfunc id: " + err.Error()
					return ot
				}
				ins.Constant = int64(id)
				ins.Offset = 0
			} else if errors.Is(err, btf.ErrNotFound) {
				*ins = asm.BuiltinFunc(kfuncCallPoisonBase).Call()
			} else {
				ot.Err = "kfunc: " + err.Error()
				return ot
			}
		}
	}
	raw, err := marshal(insns)
	if err != nil {
		ot.Err = "marshal: " + err.Error()
		return ot
	}
	ot.Sha1, ot.Sha256 = kernelTags(raw)
	return ot
}

func marshal(insns asm.Instructions) ([]byte, error) {
	var buf bytes.Buffer
	if err := insns.Marshal(&buf, binary.LittleEndian); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// kernelTags mirrors bpf_prog_calc_tag on raw instruction bytes: the imm of a
// map-fd or map-value ld_imm64 and of its second half are zeroed, then the
// first 8 bytes of SHA-1 (kernels up to 6.18) and SHA-256 (later).
func kernelTags(raw []byte) (string, string) {
	b := append([]byte(nil), raw...)
	wasLdMap := false
	for off := 0; off+8 <= len(b); off += 8 {
		code := b[off]
		src := b[off+1] >> 4
		dst := b[off+1] & 0xf
		insOff := binary.LittleEndian.Uint16(b[off+2:])
		switch {
		case !wasLdMap && code == 0x18 && (src == 1 || src == 2):
			wasLdMap = true
			binary.LittleEndian.PutUint32(b[off+4:], 0)
		case wasLdMap && code == 0 && dst == 0 && src == 0 && insOff == 0:
			wasLdMap = false
			binary.LittleEndian.PutUint32(b[off+4:], 0)
		default:
			wasLdMap = false
		}
	}
	s1 := sha1.Sum(b) //nolint:gosec // kernel tag algorithm
	s2 := sha256.Sum256(b)
	return hex.EncodeToString(s1[:8]), hex.EncodeToString(s2[:8])
}

type tagCompare struct {
	Kernel        string   `json:"kernel_release"`
	Programs      int      `json:"programs_in_object"`
	Loaded        int      `json:"loaded_on_this_kernel"`
	OfflineMatch  int      `json:"offline_match"`
	OfflineAlgo   string   `json:"offline_match_algorithm"`
	StockMatch    int      `json:"stock_pre_core_match"`
	WithRelocs    int      `json:"loaded_with_core_relocations"`
	Mismatches    []string `json:"offline_mismatches,omitempty"`
	LoadFailures  []string `json:"load_failures,omitempty"`
	CiliumProbe   string   `json:"cilium_probe_read_feature_probe_capless"`
	ProbeReadBTF  bool     `json:"btf_has_probe_read_kernel"`
	OfflineCaps   string   `json:"offline_cap_eff"`
	OfflineUID    string   `json:"offline_uid"`
	ModuleTargets []string `json:"module_btf_targets"`
}

func cmdTagsCompare(args []string) error {
	fs := flag.NewFlagSet("tags-compare", flag.ExitOnError)
	kp := fs.String("kernel", "", "tags-root output")
	op := fs.String("offline", "", "tags-offline output")
	out := fs.String("out", "", "output")
	_ = fs.Parse(args)
	var kt []kernelTag
	var or offlineReport
	if err := readJSON(*kp, &kt); err != nil {
		return err
	}
	if err := readJSON(*op, &or); err != nil {
		return err
	}
	var u unix.Utsname
	_ = unix.Uname(&u)
	cmp := tagCompare{Kernel: unix.ByteSliceToString(u.Release[:]), Programs: len(kt),
		CiliumProbe: or.CiliumProbeReadErr, ProbeReadBTF: or.BTFHasProbeRead,
		OfflineCaps: or.Caps["CapEff"], OfflineUID: or.Caps["Uid"], ModuleTargets: or.Modules}
	off := map[string]offlineTag{}
	for _, t := range or.Tags {
		off[t.Name] = t
	}
	algos := map[string]int{}
	for _, k := range kt {
		if k.Tag == "" {
			cmp.LoadFailures = append(cmp.LoadFailures, k.Name+": "+k.LoadErr)
			continue
		}
		cmp.Loaded++
		o := off[k.Name]
		if o.Relocs > 0 {
			cmp.WithRelocs++
		}
		if o.Stock == k.Tag {
			cmp.StockMatch++
		}
		switch k.Tag {
		case o.Sha1:
			cmp.OfflineMatch++
			algos["sha1"]++
		case o.Sha256:
			cmp.OfflineMatch++
			algos["sha256"]++
		default:
			cmp.Mismatches = append(cmp.Mismatches, fmt.Sprintf("%s kernel=%s offline=%s/%s err=%s", k.Name, k.Tag, o.Sha1, o.Sha256, o.Err))
		}
	}
	cmp.OfflineAlgo = fmt.Sprint(algos)
	return writeJSON(*out, cmp)
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
