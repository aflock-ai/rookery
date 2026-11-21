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
	"testing"
)

// The exec event carries argv from the kernel (#12594): hdr(56) + comm(16) +
// argv_len(4) + flags(4) + filename(4096) + img_ino(8) + img_dev(4) +
// kpath_len(4) + img_ctime_sec(8) + img_ctime_nsec(4) + pad(4) + img_size(8)
// + kpath(256) + argv. Userspace never reads
// /proc/<pid>/cmdline for it again, so the layout is the contract.
func execEventBytes(comm, filename string, argv []byte, flags uint32) []byte {
	return execEventBytesImage(comm, filename, "", 0, 0, argv, flags)
}

func execEventBytesImage(comm, filename, kpath string, ino uint64, dev uint32, argv []byte, flags uint32) []byte {
	raw := make([]byte, execveEventSize+len(argv))
	binary.LittleEndian.PutUint32(raw[0:], EVT_EXECVE)
	binary.LittleEndian.PutUint32(raw[16:], 4242) // pid
	binary.LittleEndian.PutUint32(raw[20:], 4242) // tgid
	binary.LittleEndian.PutUint32(raw[24:], 7)    // ppid
	const commOff = cilockHdrSize
	const argvLenOff = commOff + taskCommLen
	copy(raw[commOff:argvLenOff], comm)
	binary.LittleEndian.PutUint32(raw[argvLenOff:], uint32(len(argv)))
	binary.LittleEndian.PutUint32(raw[argvLenOff+4:], flags)
	copy(raw[argvLenOff+8:argvLenOff+8+maxPath], filename)
	img := argvLenOff + 8 + maxPath
	binary.LittleEndian.PutUint64(raw[img:], ino)
	binary.LittleEndian.PutUint32(raw[img+8:], dev)
	if kpath != "" {
		binary.LittleEndian.PutUint32(raw[img+12:], uint32(len(kpath)+1)) // bpf_d_path counts the NUL
	}
	copy(raw[img+16+execImageStateLen:img+16+execImageStateLen+execKPathLen], kpath)
	copy(raw[img+16+execImageStateLen+execKPathLen:], argv)
	return raw
}

// withImageState writes the kernel's (ctime, size) into an event built by
// execEventBytesImage.
func withImageState(raw []byte, sec int64, nsec uint32, size uint64) []byte {
	const stateOff = cilockHdrSize + taskCommLen + 4 + 4 + maxPath + 16
	binary.LittleEndian.PutUint64(raw[stateOff:], uint64(sec))
	binary.LittleEndian.PutUint32(raw[stateOff+8:], nsec)
	binary.LittleEndian.PutUint64(raw[stateOff+16:], size)
	return raw
}

// The image's change state decodes only under its own flag, and only beside
// an identity: a state without (dev, ino) names no inode.
func TestExecEvent_DecodesTheImageState(t *testing.T) {
	raw := withImageState(execEventBytesImage("tool", "/usr/bin/tool", "", 77, 0x2a, nil, execFlagImageID|execFlagImageNamed|execFlagImageState),
		1700000000, 123456789, 4096)
	ev, err := decodeExecveEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !ev.ImageNamed || !ev.ImageStateValid || ev.ImageCtimeSec != 1700000000 || ev.ImageCtimeNsec != 123456789 || ev.ImageSize != 4096 {
		t.Fatalf("state decoded wrong: %+v", ev)
	}
	for name, flags := range map[string]uint32{
		"flag clear":  execFlagImageID,
		"no identity": execFlagImageState,
		"neither":     0,
		"kpath only":  execFlagKPath,
	} {
		ev, err := decodeExecveEvent(withImageState(execEventBytesImage("tool", "/usr/bin/tool", "/usr/bin/tool", 77, 0x2a, nil, flags),
			1700000000, 1, 4096))
		if err != nil {
			t.Fatal(err)
		}
		if ev.ImageStateValid || ev.ImageCtimeSec != 0 || ev.ImageCtimeNsec != 0 || ev.ImageSize != 0 {
			t.Errorf("%s: state decoded without the flag and identity: %+v", name, ev)
		}
	}
	// An identity without the named bit is an interpreter exec's check on the caller's name.
	ev, err = decodeExecveEvent(execEventBytesImage("tool", "/tmp/script", "", 77, 0x2a, nil, execFlagImageID))
	if err != nil {
		t.Fatal(err)
	}
	if !ev.ImageIDValid || ev.ImageNamed {
		t.Fatalf("interpreter identity decoded as the named image's: %+v", ev)
	}
	// The kpath must still come from after the state, not overlap it.
	ev, err = decodeExecveEvent(withImageState(execEventBytesImage("tool", "/dev/fd/3", "/memfd:x (deleted)", 77, 1, []byte("x\x00"),
		execFlagKPath|execFlagImageID|execFlagImageState), 5, 6, 7))
	if err != nil {
		t.Fatal(err)
	}
	if ev.KPath != "/memfd:x (deleted)" || string(ev.Argv) != "x\x00" || ev.ImageSize != 7 {
		t.Fatalf("fields after the state shifted: %+v", ev)
	}
}

// execveat on a descriptor names no file: the kernel's filename is
// "/dev/fd/N[/rel]", which in cilock names cilock's descriptor. The event
// carries the kernel's own name and inode of the image it opened.
func TestExecEvent_CarriesTheImageTheKernelOpened(t *testing.T) {
	argv := []byte("scen\x00")
	ev, err := decodeExecveEvent(execEventBytesImage("scen", "/dev/fd/3", "/memfd:scen (deleted)", 77, 0x2a, argv,
		execFlagKPath|execFlagImageID))
	if err != nil {
		t.Fatal(err)
	}
	if ev.Filename != "/dev/fd/3" || ev.KPath != "/memfd:scen (deleted)" || !ev.ImageIDValid || ev.ImageIno != 77 || ev.ImageDev != 0x2a {
		t.Fatalf("image decoded wrong: %+v", ev)
	}
	if !bytes.Equal(ev.Argv, argv) {
		t.Fatalf("argv = %q, want %q", ev.Argv, argv)
	}
	// Without the flags the fields are not the kernel's: never decoded.
	ev, err = decodeExecveEvent(execEventBytesImage("scen", "/dev/fd/3", "/stale", 77, 1, nil, 0))
	if err != nil {
		t.Fatal(err)
	}
	if ev.KPath != "" || ev.ImageIDValid || ev.ImageIno != 0 {
		t.Fatalf("unflagged image fields decoded: %+v", ev)
	}
}

func TestExecEvent_CarriesArgvFromTheKernel(t *testing.T) {
	if execveEventSize != 56+16+4+4+maxPath+8+4+4+24+256 || execArgvMax != 131072 {
		t.Fatalf("execveEventSize = %d, execArgvMax = %d: layout changed without this test", execveEventSize, execArgvMax)
	}
	argv := []byte("git\x00clone\x00--quiet\x00file:///srv/origin\x00checkout\x00")
	ev, err := decodeExecveEvent(execEventBytes("git", "/usr/bin/git", argv, 0))
	if err != nil {
		t.Fatal(err)
	}
	if ev.PID != 4242 || ev.PPID != 7 || ev.Comm != "git" || ev.Filename != "/usr/bin/git" {
		t.Fatalf("header/comm/filename decoded wrong: %+v", ev)
	}
	if !bytes.Equal(ev.Argv, argv) {
		t.Fatalf("argv = %q, want %q", ev.Argv, argv)
	}
	if ev.ArgvTruncated || ev.ArgvUnread || ev.FromEntry {
		t.Fatalf("flags decoded as set on a clean event: %+v", ev)
	}
}

func TestExecEvent_FlagsAreDistinct(t *testing.T) {
	for _, tc := range []struct {
		flag                     uint32
		truncated, unread, entry bool
	}{
		{execFlagArgvTruncated, true, false, false},
		{execFlagArgvUnread, false, true, false},
		{execFlagFromEntry, false, false, true},
	} {
		ev, err := decodeExecveEvent(execEventBytes("x", "/x", nil, tc.flag))
		if err != nil {
			t.Fatal(err)
		}
		if ev.ArgvTruncated != tc.truncated || ev.ArgvUnread != tc.unread || ev.FromEntry != tc.entry {
			t.Errorf("flag %#x decoded as truncated=%v unread=%v entry=%v", tc.flag, ev.ArgvTruncated, ev.ArgvUnread, ev.FromEntry)
		}
		if len(ev.Argv) != 0 {
			t.Errorf("flag %#x: argv_len 0 decoded %d bytes of argv", tc.flag, len(ev.Argv))
		}
	}
}

// The kernel emits the record at its actual length. A length field past
// the record, or past the 128 KiB buffer, must clamp, never read beyond.
func TestExecEvent_ArgvLenIsBoundedByTheRecord(t *testing.T) {
	argv := []byte("a\x00b\x00")
	raw := execEventBytes("x", "/x", argv, 0)
	binary.LittleEndian.PutUint32(raw[cilockHdrSize+taskCommLen:], execArgvMax+100)
	ev, err := decodeExecveEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ev.Argv, argv) {
		t.Fatalf("a length past the record decoded %q; must clamp to the %d bytes present", ev.Argv, len(argv))
	}
	long := bytes.Repeat([]byte("x"), 20000) // a real Go compile line is about 8.2 KiB; this is past the old 8 KiB buffer
	ev, err = decodeExecveEvent(execEventBytes("compile", "/usr/local/go/pkg/tool/linux_amd64/compile", long, 0))
	if err != nil {
		t.Fatal(err)
	}
	if len(ev.Argv) != len(long) || ev.ArgvTruncated {
		t.Fatalf("a 20000-byte argv decoded as %d bytes (truncated=%v)", len(ev.Argv), ev.ArgvTruncated)
	}
}

// The mount namespace decodes only under its own flag, from the word the
// image state left as padding, and moves nothing after it.
func TestExecEvent_DecodesTheMountNamespace(t *testing.T) {
	const stateOff = cilockHdrSize + taskCommLen + 4 + 4 + maxPath + 16
	build := func(flags uint32) []byte {
		raw := withImageState(execEventBytesImage("tool", "/usr/bin/tool", "/usr/bin/tool", 77, 0x2a, []byte("x\x00"),
			flags|execFlagKPath|execFlagImageID|execFlagImageState|execFlagImageNamed), 5, 6, 7)
		binary.LittleEndian.PutUint32(raw[stateOff+12:], 4026531841)
		return raw
	}
	ev, err := decodeExecveEvent(build(execFlagMntNs))
	if err != nil {
		t.Fatal(err)
	}
	if !ev.MntNsValid || ev.MntNs != 4026531841 || ev.ImageCtimeNsec != 6 || ev.ImageSize != 7 || ev.KPath != "/usr/bin/tool" || string(ev.Argv) != "x\x00" {
		t.Fatalf("mount namespace decoded wrong or shifted a field: %+v", ev)
	}
	if ev, err = decodeExecveEvent(build(0)); err != nil || ev.MntNsValid || ev.MntNs != 0 {
		t.Fatalf("mount namespace decoded without its flag: %+v %v", ev, err)
	}
}
