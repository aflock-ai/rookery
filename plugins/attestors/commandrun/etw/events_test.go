// jade:ring local
package etw

import (
	"encoding/binary"
	"testing"
	"unicode/utf16"
)

func u32(v uint32) []byte { b := make([]byte, 4); binary.LittleEndian.PutUint32(b, v); return b }
func u64(v uint64) []byte { b := make([]byte, 8); binary.LittleEndian.PutUint64(b, v); return b }
func wstr(s string) []byte {
	u := utf16.Encode([]rune(s + "\x00"))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return b
}

func hdr(p string, id uint16, op uint8, pid uint32) Header {
	return Header{Provider: p, ID: id, Opcode: op, PID: pid, TID: pid + 1, Time: 1000}
}

func TestDecodeKernelProcessStart(t *testing.T) {
	p := MapProps{"ProcessID": u32(42), "ParentProcessID": u32(7), "CreateTime": u64(500),
		"ImageName":             wstr(`\Device\HarddiskVolume3\Windows\System32\cmd.exe`),
		"ProcessSequenceNumber": u64(900), "ParentProcessSequenceNumber": u64(800)}
	ev, err := Decode(hdr(ProviderKernelProcess, 1, 0, 7), p)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Kind != KindProcStart || ev.PID != 42 || ev.ParentPID != 7 || ev.Seq != 900 || ev.ParentSeq != 800 {
		t.Fatalf("got %+v", ev)
	}
	if ev.Image != `\Device\HarddiskVolume3\Windows\System32\cmd.exe` || ev.Classic {
		t.Fatalf("image %q classic %v", ev.Image, ev.Classic)
	}
}

// The sequence numbers are optional (older versions); everything else is not.
func TestDecodeKernelProcessStartWithoutSequence(t *testing.T) {
	p := MapProps{"ProcessID": u32(42), "ParentProcessID": u32(7), "ImageName": wstr("a.exe")}
	ev, err := Decode(hdr(ProviderKernelProcess, 1, 0, 7), p)
	if err != nil || ev.Seq != 0 {
		t.Fatalf("ev %+v err %v", ev, err)
	}
	if _, err := Decode(hdr(ProviderKernelProcess, 1, 0, 7), MapProps{"ProcessID": u32(1)}); err == nil {
		t.Fatal("a start with no parent must not decode")
	}
}

func TestDecodeClassicProcess(t *testing.T) {
	p := MapProps{"ProcessId": u32(42), "ParentId": u32(7), "ImageFileName": []byte("cmd.exe\x00"),
		"CommandLine": wstr(`cmd /c "type a.txt"`)}
	for op, want := range map[uint8]Kind{1: KindProcStart, 3: KindProcRundown, 2: KindProcStop} {
		ev, err := Decode(hdr(ProviderClassicProcess, 0, op, 7), p)
		if err != nil || ev.Kind != want {
			t.Fatalf("op %d: %+v %v", op, ev, err)
		}
		if want != KindProcStop && (!ev.Classic || ev.Cmdline != `cmd /c "type a.txt"` || ev.Image != "cmd.exe") {
			t.Fatalf("op %d: %+v", op, ev)
		}
	}
	if ev, err := Decode(hdr(ProviderClassicProcess, 0, 4, 7), p); err != nil || ev.Kind != KindIgnored {
		t.Fatalf("DCEnd is ignored, got %+v %v", ev, err)
	}
}

func TestDecodeFileEvents(t *testing.T) {
	create := MapProps{"FileObject": u64(0xffff1), "CreateOptions": u32(0x01000020), "FileName": wstr(`\Device\HarddiskVolume3\w\a.txt`)}
	ev, err := Decode(hdr(ProviderKernelFile, 12, 0, 9), create)
	if err != nil || ev.Kind != KindFileCreate || ev.FileObject != 0xffff1 || ev.CreateOptions != 0x01000020 || ev.New {
		t.Fatalf("%+v %v", ev, err)
	}
	ev, err = Decode(hdr(ProviderKernelFile, 30, 0, 9), create)
	if err != nil || ev.Kind != KindFileCreate || !ev.New {
		t.Fatalf("CreateNewFile: %+v %v", ev, err)
	}
	fo := MapProps{"FileObject": u64(0xffff1), "FileKey": u64(0xaa)}
	for id, want := range map[uint16]Kind{13: KindFileCleanup, 14: KindFileClose, 15: KindFileRead, 16: KindFileWrite, 17: KindFileSetInfo, 19: KindFileRename, 18: KindFileDelete} {
		ev, err := Decode(hdr(ProviderKernelFile, id, 0, 9), fo)
		if err != nil || ev.Kind != want || ev.FileObject != 0xffff1 {
			t.Fatalf("id %d: %+v %v", id, ev, err)
		}
	}
	if _, err := Decode(hdr(ProviderKernelFile, 16, 0, 9), MapProps{}); err == nil {
		t.Fatal("a write with no FileObject must not decode")
	}
	if ev, err := Decode(hdr(ProviderKernelFile, 22, 0, 9), fo); err != nil || ev.Kind != KindIgnored {
		t.Fatalf("QueryInfo is ignored: %+v %v", ev, err)
	}
}

func TestDecodeLostAndUnknown(t *testing.T) {
	if ev, err := Decode(hdr(ProviderRTLost, 0, 32, 0), MapProps{}); err != nil || ev.Kind != KindLost || ev.Lost != 1 {
		t.Fatalf("%+v %v", ev, err)
	}
	if ev, err := Decode(hdr(ProviderRTLost, 0, 33, 0), MapProps{}); err != nil || ev.Kind != KindLostBuffer {
		t.Fatalf("%+v %v", ev, err)
	}
	// Recorded on Windows Server 2025: the session header (opcodes 5, 8, 32)
	// and the configuration rundown (opcodes 10-37) are not losses and not
	// activity; they are counted, never decoded.
	for _, p := range []string{ProviderEventTrace, ProviderSystemConfig} {
		for _, op := range []uint8{5, 8, 32, 14} {
			if ev, err := Decode(hdr(p, 0, op, 0), MapProps{}); err != nil || ev.Kind != KindNonActivity {
				t.Fatalf("%s op %d: %+v %v", p, op, ev, err)
			}
		}
	}
	// An unknown provider is an error, not an ignore: it would hide a
	// session that enabled something this package cannot read.
	if _, err := Decode(hdr("00000000-0000-0000-0000-000000000000", 1, 0, 1), MapProps{}); err == nil {
		t.Fatal("unknown provider decoded")
	}
}

func TestPropsRejectShortAndUnterminated(t *testing.T) {
	p := MapProps{"x": []byte{1, 2}, "s": {0x61, 0x00, 0x62, 0x00}}
	if _, ok := p.U32("x"); ok {
		t.Fatal("a 2-byte value read as u32")
	}
	if _, ok := p.WStr("s"); ok {
		t.Fatal("an unterminated UTF-16 string was accepted")
	}
	if _, ok := p.U32("missing"); ok {
		t.Fatal("missing property read")
	}
}
