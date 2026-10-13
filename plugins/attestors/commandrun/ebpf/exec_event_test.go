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

// The exec event carries argv from the kernel (#12594): hdr(32) + comm(16) +
// argv_len(4) + flags(4) + filename(4096) + argv(8192). Userspace never
// reads /proc/<pid>/cmdline for it again, so the layout is the contract.
func execEventBytes(comm, filename string, argv []byte, flags uint32) []byte {
	raw := make([]byte, execveEventSize+len(argv))
	binary.LittleEndian.PutUint32(raw[0:], EVT_EXECVE)
	binary.LittleEndian.PutUint32(raw[16:], 4242) // pid
	binary.LittleEndian.PutUint32(raw[20:], 4242) // tgid
	binary.LittleEndian.PutUint32(raw[24:], 7)    // ppid
	copy(raw[32:48], comm)
	binary.LittleEndian.PutUint32(raw[48:], uint32(len(argv)))
	binary.LittleEndian.PutUint32(raw[52:], flags)
	copy(raw[56:56+maxPath], filename)
	copy(raw[56+maxPath:], argv)
	return raw
}

func TestExecEvent_CarriesArgvFromTheKernel(t *testing.T) {
	if execveEventSize != 32+16+4+4+maxPath || execArgvMax != 131072 {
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
	binary.LittleEndian.PutUint32(raw[48:], execArgvMax+100)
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
