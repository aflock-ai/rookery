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
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"
)

func TestDecodeOpenatEvent_WriterStateIsPadHighByte(t *testing.T) {
	for _, tc := range []struct {
		pad     uint32
		want    uint8
		bornGen uint32
	}{
		{0x0300, WriterStateCleanAtOpen, 0x5eed1234},
		{0x03ff, WriterStateCleanAtOpen, 0x5eed1234}, // the stash-only low byte is ignored
		{0x00ff, WriterStateNone, 0x5eed1234},
		{0x0800, WriterStateLedgerFull, 0x5eed1234},
		{0xfe0200, WriterStateCreatedNow, 0x5eed1234}, // bits above 16 are neither the state nor the key bit
		{0x10300, WriterStateCleanAtOpen, 0},          // BORN_KEY_NOGEN: the ledger keyed it with gen 0
		{0xff0200, WriterStateCreatedNow, 0},
	} {
		raw := make([]byte, openatEventSize)
		binary.LittleEndian.PutUint32(raw[0:], EVT_OPENAT)
		binary.LittleEndian.PutUint32(raw[96:], 0x5eed1234) // gen, beside pad
		binary.LittleEndian.PutUint32(raw[100:], tc.pad)
		copy(raw[112:], "cc1")
		ev, err := decodeOpenatEvent(raw)
		if err != nil {
			t.Fatal(err)
		}
		if ev.WriterState != tc.want || ev.Gen != 0x5eed1234 || ev.BornGen != tc.bornGen || ev.Comm != "cc1" {
			t.Errorf("pad %#x: WriterState %d gen %#x bornGen %#x comm %q, want state %d bornGen %#x",
				tc.pad, ev.WriterState, ev.Gen, ev.BornGen, ev.Comm, tc.want, tc.bornGen)
		}
	}
}

// The Go constants are the wire codes the BPF side writes; a renumbering on
// either side silently turns one verdict into another.
func TestWriterStateConstantsMatchBPFDefines(t *testing.T) {
	src, err := os.ReadFile("bpf/openat_kprobe.bpf.c")
	if err != nil {
		t.Fatalf("read BPF source: %v", err)
	}
	defs := map[string]uint64{}
	for _, m := range regexp.MustCompile(`(?m)^#define\s+(WST_\w+)\s+(\d+)\b`).FindAllStringSubmatch(string(src), -1) {
		v, _ := strconv.ParseUint(m[2], 10, 8)
		defs[m[1]] = v
	}
	want := map[string]uint8{
		"WST_NONE":            WriterStateNone,
		"WST_ABSENT":          WriterStateAbsent,
		"WST_CREATED_NOW":     WriterStateCreatedNow,
		"WST_CLEAN_AT_OPEN":   WriterStateCleanAtOpen,
		"WST_TAINTED_AT_OPEN": WriterStateTaintedAtOpen,
		"WST_UNSUPPORTED_FS":  WriterStateUnsupportedFS,
		"WST_MULTI":           WriterStateMulti,
		"WST_NONREGULAR":      WriterStateNonRegular,
		"WST_LEDGER_FULL":     WriterStateLedgerFull,
	}
	if len(defs) == 0 {
		// The BPF piece of the ledger has not landed in this tree yet.
		t.Skip("no WST_* defines in openat_kprobe.bpf.c yet")
	}
	for name, v := range want {
		got, ok := defs[name]
		if !ok {
			t.Errorf("%s is not defined in openat_kprobe.bpf.c", name)
			continue
		}
		if got != uint64(v) {
			t.Errorf("%s = %d in C, %d in Go", name, got, v)
		}
	}
	for name := range defs {
		if _, ok := want[name]; !ok && name != "WST_SHIFT" {
			t.Errorf("%s is defined in C with no Go WriterState", name)
		}
	}
	if !regexp.MustCompile(`(?m)^#define\s+WST_SHIFT\s+8\b`).Match(src) {
		t.Error("WST_SHIFT is not 8: the Go decoder reads pad bits 8-15")
	}
}

func TestWritersMode(t *testing.T) {
	all := func() map[string]bool {
		return map[string]bool{BornHookOpen: true, BornHookReceive: true, BornHookTruncate: true, BornHookPerm: true, BornHookFileTruncate: true, BornHookIoctl: true, BornHookIoctlCompat: true, BornHookDropNlink: true, BornHookClearNlink: true, BornHookSetNlink: true}
	}
	zero := func() map[string]uint64 {
		return map[string]uint64{BornHookOpen: 0, BornHookReceive: 0, BornHookTruncate: 0, BornHookPerm: 0, BornHookFileTruncate: 0, BornHookIoctl: 0, BornHookIoctlCompat: 0, BornHookDropNlink: 0, BornHookClearNlink: 0, BornHookSetNlink: 0}
	}
	type in struct {
		attached map[string]bool
		lineage  bool
		measured bool
		misses   map[string]uint64
		overflow uint64
	}
	healthy := func() in { return in{all(), true, true, zero(), 0} }
	cases := []struct {
		name       string
		mut        func(*in)
		wantMode   string
		wantReason string
	}{
		{"healthy", func(*in) {}, WritersModeBornLedger, ""},
		{"open hook missing", func(i *in) { delete(i.attached, BornHookOpen) }, WritersModeOff, "fentry/security_file_open not attached"},
		{"receive hook false", func(i *in) { i.attached[BornHookReceive] = false }, WritersModeOff, "fentry/security_file_receive not attached"},
		{"truncate hook missing", func(i *in) { delete(i.attached, BornHookTruncate) }, WritersModeOff, "fentry/security_path_truncate not attached"},
		{"first failing hook named", func(i *in) { i.attached = map[string]bool{} }, WritersModeOff, "fentry/security_file_open not attached"},
		{"no lineage", func(i *in) { i.lineage = false }, WritersModeOff, "fentry/wake_up_new_task not attached: no fork lineage"},
		{"hook beats lineage", func(i *in) { i.lineage = false; delete(i.attached, BornHookTruncate) }, WritersModeOff, "fentry/security_path_truncate not attached"},
		{"unmeasured", func(i *in) { i.measured = false }, WritersModeOff, "recursion_misses not reported by this kernel"},
		{"miss on receive", func(i *in) { i.misses[BornHookReceive] = 2 }, WritersModeOff, "fentry/security_file_receive missed 2 runs"},
		{"miss count absent", func(i *in) { delete(i.misses, BornHookTruncate) }, WritersModeOff, "fentry/security_path_truncate recursion_misses not read"},
		{"nil misses", func(i *in) { i.misses = nil }, WritersModeOff, "fentry/security_file_open recursion_misses not read"},
		{"overflow", func(i *in) { i.overflow = 1 }, WritersModeOff, "born ledger full: 1 inserts refused"},
		{"unmeasured beats overflow", func(i *in) { i.measured = false; i.overflow = 9 }, WritersModeOff, "recursion_misses not reported by this kernel"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			i := healthy()
			tc.mut(&i)
			mode, reason := writersMode(i.attached, i.lineage, i.measured, i.misses, i.overflow)
			if mode != tc.wantMode || reason != tc.wantReason {
				t.Errorf("got (%q, %q), want (%q, %q)", mode, reason, tc.wantMode, tc.wantReason)
			}
		})
	}
}

func progInfoSpec(t *testing.T, members ...string) *btf.Spec {
	t.Helper()
	u64 := &btf.Int{Name: "__u64", Size: 8}
	st := &btf.Struct{Name: "bpf_prog_info", Size: uint32(8 * len(members))}
	for i, m := range members {
		st.Members = append(st.Members, btf.Member{Name: m, Type: u64, Offset: btf.Bits(64 * i)})
	}
	b, err := btf.NewBuilder([]btf.Type{st}, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := b.Marshal(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := btf.LoadSpecFromReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

func TestRecursionMissesMeasuredReadsProgInfoBTF(t *testing.T) {
	if !recursionMissesInBTF(progInfoSpec(t, "run_time_ns", "run_cnt", "recursion_misses")) {
		t.Error("bpf_prog_info with recursion_misses: not measured")
	}
	if recursionMissesInBTF(progInfoSpec(t, "run_time_ns", "run_cnt")) {
		t.Error("bpf_prog_info without recursion_misses: measured")
	}
	if recursionMissesInBTF(nil) {
		t.Error("no kernel BTF: measured")
	}
	u64 := &btf.Int{Name: "__u64", Size: 8}
	other := &btf.Struct{Name: "bpf_map_info", Size: 8, Members: []btf.Member{{Name: "recursion_misses", Type: u64}}}
	b, _ := btf.NewBuilder([]btf.Type{other}, nil)
	raw, _ := b.Marshal(nil, nil)
	spec, err := btf.LoadSpecFromReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if recursionMissesInBTF(spec) {
		t.Error("recursion_misses on another struct counted as bpf_prog_info's")
	}
}

func TestDecodeBornStats(t *testing.T) {
	enc := func(n int) []byte {
		b := make([]byte, 8*n)
		for i := 0; i < n; i++ {
			binary.NativeEndian.PutUint64(b[8*i:], uint64(i+1))
		}
		return b
	}
	want := WritersCapture{Overflow: 1, Births: 2, EExist: 3, TaintOpen: 4, TaintRecv: 5, TaintTrunc: 6, RaceTaint: 7, LineageMiss: 8, TaintPerm: 9, TaintIoctl: 10, Deaths: 11}
	for _, n := range []int{11, 13} { // 13: the trailing fence fields
		var got WritersCapture
		if err := decodeBornStats(enc(n), &got); err != nil {
			t.Fatalf("%d fields: %v", n, err)
		}
		if got.Overflow != want.Overflow || got.Births != want.Births || got.EExist != want.EExist ||
			got.TaintOpen != want.TaintOpen || got.TaintRecv != want.TaintRecv || got.TaintTrunc != want.TaintTrunc ||
			got.RaceTaint != want.RaceTaint || got.LineageMiss != want.LineageMiss || got.TaintPerm != want.TaintPerm ||
			got.TaintIoctl != want.TaintIoctl || got.Deaths != want.Deaths {
			t.Errorf("%d fields: decoded %+v", n, got)
		}
	}
	for _, c := range []struct {
		n       int
		counted bool
	}{{13, false}, {14, true}} { // 14: lineage_recv after the fence words
		var got WritersCapture
		if err := decodeBornStats(enc(c.n), &got); err != nil {
			t.Fatalf("%d fields: %v", c.n, err)
		}
		if got.ReceivedCounted != c.counted || (c.counted && got.Received != 14) || (!c.counted && got.Received != 0) {
			t.Errorf("%d fields: Received %d counted %v", c.n, got.Received, got.ReceivedCounted)
		}
	}
	for _, c := range []struct {
		n       int
		counted bool
	}{{14, false}, {15, true}} { // 15: vm_cross after lineage_recv
		var got WritersCapture
		if err := decodeBornStats(enc(c.n), &got); err != nil {
			t.Fatalf("%d fields: %v", c.n, err)
		}
		if got.MemoryCrossCounted != c.counted || (c.counted && got.MemoryCrossProcess != 15) || (!c.counted && got.MemoryCrossProcess != 0) {
			t.Errorf("%d fields: MemoryCrossProcess %d counted %v", c.n, got.MemoryCrossProcess, got.MemoryCrossCounted)
		}
	}
	for _, c := range []struct {
		n       int
		counted bool
	}{{15, false}, {16, true}} { // 16: pre_overflow after vm_cross
		var got WritersCapture
		if err := decodeBornStats(enc(c.n), &got); err != nil {
			t.Fatalf("%d fields: %v", c.n, err)
		}
		if got.PreCounted != c.counted || (c.counted && got.PreOverflow != 16) || (!c.counted && got.PreOverflow != 0) {
			t.Errorf("%d fields: PreOverflow %d counted %v", c.n, got.PreOverflow, got.PreCounted)
		}
	}
	// 17: stacked_touch after pre_overflow. A record without it leaves the
	// stacked opens unmeasured, which makes every race unknown.
	for _, c := range []struct {
		n       int
		counted bool
	}{{16, false}, {17, true}} {
		var got WritersCapture
		if err := decodeBornStats(enc(c.n), &got); err != nil {
			t.Fatalf("%d fields: %v", c.n, err)
		}
		if got.StackedCounted != c.counted || (c.counted && got.StackedTouch != 17) || (!c.counted && got.StackedTouch != 0) {
			t.Errorf("%d fields: StackedTouch %d counted %v", c.n, got.StackedTouch, got.StackedCounted)
		}
		intact := got
		intact.Mode, intact.TouchObserved = WritersModeBornLedger, true
		intact.StackedTouch, intact.PreOverflow = 0, 0
		if lost := raceNotesLost(intact); lost == c.counted {
			t.Errorf("%d fields: raceNotesLost = %v with the other counters intact", c.n, lost)
		}
		if v := raceVerdictOf(raceBytes(1, 1, 0, 0, 0, 0), raceNotesLost(intact)); c.counted == (v != RacersBuild) {
			t.Errorf("%d fields: a build-only race is %q", c.n, v)
		}
	}
	var got WritersCapture
	if err := decodeBornStats(enc(10), &got); err == nil {
		t.Error("an 80-byte born_stats decoded: it lacks deaths")
	}
}

func TestBornKeyLayout(t *testing.T) {
	k := bornKey(unix.Mkdev(259, 3), 0xabcdef0123, 0x5eed1234)
	if len(k) != 16 {
		t.Fatalf("key is %d bytes; struct born_key is 16", len(k))
	}
	if ino := binary.NativeEndian.Uint64(k[0:]); ino != 0xabcdef0123 {
		t.Errorf("ino %#x", ino)
	}
	if dev := binary.NativeEndian.Uint32(k[8:]); dev != 259<<20|3 {
		t.Errorf("dev %#x, want the kernel MKDEV encoding %#x", dev, 259<<20|3)
	}
	if gen := binary.NativeEndian.Uint32(k[12:]); gen != 0x5eed1234 {
		t.Errorf("gen %#x", gen)
	}
}

func TestPruneBornHooks(t *testing.T) {
	spec := &ebpf.CollectionSpec{Programs: map[string]*ebpf.ProgramSpec{
		"fentry_security_file_receive":  {},
		"fentry_security_path_truncate": {},
		"fentry_security_file_open":     {},
	}}
	why := pruneBornHooks(spec, func(name string) (int, bool) {
		switch name {
		case "security_file_receive":
			return 1, true
		case "security_path_truncate":
			return 0, false
		}
		return 0, false
	})
	if _, ok := spec.Programs["fentry_security_file_receive"]; !ok {
		t.Error("receive pruned though the kernel has security_file_receive(1 arg)")
	}
	if _, ok := spec.Programs["fentry_security_path_truncate"]; ok {
		t.Error("truncate kept though the kernel lacks security_path_truncate")
	}
	if _, ok := spec.Programs["fentry_security_file_open"]; !ok {
		t.Error("pruneBornHooks touched security_file_open, which it does not own")
	}
	if r := why[BornHookTruncate]; !strings.Contains(r, "security_path_truncate") {
		t.Errorf("prune reason %q does not name the function", r)
	}
	if _, ok := why[BornHookReceive]; ok {
		t.Error("a reason recorded for a hook that was not pruned")
	}

	spec2 := &ebpf.CollectionSpec{Programs: map[string]*ebpf.ProgramSpec{"fentry_security_file_receive": {}}}
	pruneBornHooks(spec2, func(string) (int, bool) { return 2, true })
	if _, ok := spec2.Programs["fentry_security_file_receive"]; ok {
		t.Error("receive kept though the kernel's security_file_receive takes 2 args")
	}
}

// Without the ledger maps (an object from before the ledger, or a consumer
// that never loaded) the mode is off and no lookup answers clean.
func TestWritersCaptureFailsClosedWithoutLedger(t *testing.T) {
	var nilc *Consumer
	if wc := nilc.WritersCapture(); wc.Mode != WritersModeOff || wc.Reason == "" {
		t.Errorf("nil consumer: %+v", wc)
	}
	c := &Consumer{}
	if c.BornLedgerLoaded() {
		t.Error("an empty consumer reports the ledger loaded")
	}
	wc := c.WritersCapture()
	if wc.Mode != WritersModeOff || wc.Reason != "ledger maps absent" {
		t.Errorf("no maps: %+v", wc)
	}
	present, clean, err := c.BornClean(unix.Mkdev(8, 1), 12, 0)
	if err == nil || present || clean {
		t.Errorf("BornClean without the map = (%v, %v, %v), want an error", present, clean, err)
	}
	if _, _, err := nilc.BornClean(1, 2, 3); err == nil {
		t.Error("BornClean on a nil consumer returned no error")
	}
}

// A ledger that switched itself off (a hook missed runs under load, an insert
// was refused, a hook never attached) vouches for nothing, whatever its map
// says: BornClean refuses with the reason, so no caller can take a clean entry
// from a ledger WritersCapture calls off. Measured: on 7.2 a tight open loop
// makes fentry/security_file_open miss runs (preempted inside the program) and
// the mode goes off mid-trace.
func TestBornCleanRefusesWhenTheLedgerIsOff(t *testing.T) {
	hasCaps, capEff := requireBPF(t)
	born, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: 16, ValueSize: 8, MaxEntries: 4})
	if err != nil {
		if hasCaps {
			t.Fatalf("cannot create a hash map with capabilities present (%s): %v", capEff, err)
		}
		skipOrFailUnprivileged(t, "needs CAP_BPF to create a map")
	}
	defer born.Close()
	stats, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 8 * (bornStatsFields + 2), MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer stats.Close()
	dev, ino := unix.Mkdev(8, 1), uint64(12)
	if err := born.Put(bornKey(dev, ino, 0), make([]byte, 8)); err != nil { // taint 0, dead 0, pending 0
		t.Fatal(err)
	}
	// Maps present, no hook attached: the mode is off.
	c := &Consumer{born: born, bornStats: stats, lineageForks: true}
	if w := c.WritersCapture(); w.Mode != WritersModeOff {
		t.Fatalf("a ledger with no hooks attached reports %+v", w)
	}
	present, clean, err := c.BornClean(dev, ino, 0)
	if err == nil || clean {
		t.Fatalf("BornClean on a ledger that is off = (%v, %v, %v): a clean entry was taken from it", present, clean, err)
	}
	if !strings.Contains(err.Error(), "not attached") {
		t.Errorf("the refusal does not carry the ledger's reason: %v", err)
	}
}

// The shipped object's ledger is what the Go side reads: the key BornClean
// builds, the leading counters decodeBornStats reads, and the two programs
// attachBornLedger looks up by name.
func TestBornLedgerObjectShape(t *testing.T) {
	if len(bpfObjBytes) == 0 {
		t.Skip("no embedded BPF object on this architecture")
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(bpfObjBytes))
	if err != nil {
		t.Fatal(err)
	}
	born, ok := spec.Maps["born"]
	if !ok {
		t.Skip("the embedded object predates the born ledger")
	}
	if born.Type != ebpf.Hash || born.KeySize != 16 || born.ValueSize != bornValSize {
		t.Errorf("born is %v key %d value %d; want Hash 16 %d (struct born_val with the race bytes)", born.Type, born.KeySize, born.ValueSize, bornValSize)
	}
	if pre, ok := spec.Maps["pre_open"]; !ok || pre.Type != ebpf.Hash || pre.KeySize != 16 || pre.ValueSize != 4 {
		t.Errorf("pre_open is %+v; want Hash 16 4 (the racers a birth reads)", pre)
	}
	st, ok := spec.Maps["born_stats"]
	if !ok {
		t.Fatal("born without born_stats")
	}
	if st.Type != ebpf.Array || st.MaxEntries != 1 || st.ValueSize < 8*bornStatsFields {
		t.Errorf("born_stats is %v[%d] value %d; want Array[1] of at least %d bytes", st.Type, st.MaxEntries, st.ValueSize, 8*bornStatsFields)
	}
	for _, h := range bornTaintHooks {
		p, ok := spec.Programs[h.prog]
		if !ok {
			t.Errorf("%s not in the object", h.prog)
			continue
		}
		if p.AttachTo != h.target {
			t.Errorf("%s attaches to %q, want %q", h.prog, p.AttachTo, h.target)
		}
	}
	if p, ok := spec.Programs["fentry_security_file_open"]; !ok || p.AttachTo != "security_file_open" {
		t.Error("fentry_security_file_open missing or retargeted")
	}
}

// BornClean runs the ledger's health check (WritersCapture) for every file it
// is asked about, and the check asked the kernel's BTF whether recursion_misses
// exists each time: a 40 MB parse of /sys/kernel/btf/vmlinux per written file,
// 320 s of a 372 s traced go-prometheus build on 6.8. The answer is a fact of
// the running kernel, so it is read once.
func TestRecursionMissesBTFIsReadOnce(t *testing.T) {
	loads := 0
	ask := recursionMissesOnce(func() (*btf.Spec, error) {
		loads++
		return nil, errors.New("no kernel BTF in this test")
	})
	for range 1000 {
		if ask() {
			t.Fatal("unreadable BTF must answer false: a zero fill is not a zero")
		}
	}
	if loads != 1 {
		t.Fatalf("kernel BTF loaded %d times for 1000 questions, want 1", loads)
	}
}

// A hook whose kernel function takes more arguments than the program reads is
// kept (do_dentry_open is (file, inode, open) before 6.8 and (file, open)
// after it), one that takes fewer, or is absent, is pruned with its reason.
func TestPruneBornHooksAtLeast(t *testing.T) {
	spec := &ebpf.CollectionSpec{Programs: map[string]*ebpf.ProgramSpec{
		"fentry_do_dentry_open": {}, "fentry_vfs_truncate": {}, "fentry_security_file_receive": {},
	}}
	why := pruneBornHooks(spec, func(name string) (int, bool) {
		switch name {
		case "do_dentry_open":
			return 3, true
		case "vfs_truncate":
			return 0, true
		case "security_file_receive":
			return 2, true
		}
		return 0, false
	})
	if _, ok := spec.Programs["fentry_do_dentry_open"]; !ok {
		t.Error("the open touch hook pruned though the kernel's do_dentry_open takes more arguments than it reads")
	}
	if _, ok := spec.Programs["fentry_vfs_truncate"]; ok || !strings.Contains(why[BornHookTouchTruncate], "vfs_truncate") {
		t.Errorf("a vfs_truncate with no arguments kept or unexplained: %v", why)
	}
	if _, ok := spec.Programs["fentry_security_file_receive"]; ok {
		t.Error("a hook that is not atLeast kept on a different argument count")
	}
}
