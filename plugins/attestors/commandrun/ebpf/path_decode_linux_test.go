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

package ebpf

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/aflock-ai/rookery/attestation/pathenc"
)

// oddNames are the names tracecheck's paths family creates
// (scenarios/scen.c fam_paths), with the wire form oracle.cilock_path()
// documents for each.
var oddNames = []struct {
	raw  string
	wire string
}{
	{"\xff\xfe\xc3\x28nonutf8", `\xFF\xFE\xC3(nonutf8`},
	{"nl\nname", "nl\nname"},
	{"\x01\x02ctl", "\x01\x02ctl"},
	{"a\\b", `a\\b`},
	{"sp ace", "sp ace"},
}

// Every path a ring-buffer record carries is decoded in pathenc.SanitizePath's form,
// so a name that is not UTF-8 reaches the attestation exactly, never as the
// U+FFFD encoding/json writes for a raw invalid byte. comm is not a path and
// stays as the kernel wrote it.
func TestDecodedPathsAreSanitized(t *testing.T) {
	for _, n := range oddNames {
		raw := []byte("/tmp/d/" + n.raw)
		want := "/tmp/d/" + n.wire

		op := make([]byte, openatEventSize)
		binary.LittleEndian.PutUint32(op[0:], EVT_OPENAT)
		copy(op[openatPathOff:], append(append([]byte(nil), raw...), 0))
		ev, err := decodeEvent(op)
		if err != nil {
			t.Fatal(err)
		}
		if ev.Openat.Path != want {
			t.Errorf("openat path %q, want %q", ev.Openat.Path, want)
		}

		cl := make([]byte, closeEventSize)
		binary.LittleEndian.PutUint32(cl[0:], EVT_CLOSE)
		binary.LittleEndian.PutUint32(cl[cilockHdrSize+taskCommLen+4:], uint32(len(raw)+1)) //nolint:gosec // a short fixture
		copy(cl[cilockHdrSize+taskCommLen+16:], append(append([]byte(nil), raw...), 0))
		ev, err = decodeEvent(cl)
		if err != nil {
			t.Fatal(err)
		}
		if ev.Close.Path != want {
			t.Errorf("close path %q, want %q", ev.Close.Path, want)
		}

		fo := make([]byte, fileMutationEventSize)
		binary.LittleEndian.PutUint32(fo[0:], EVT_RENAMEAT)
		copy(fo[cilockHdrSize+16:], "mv\x00")
		copy(fo[cilockHdrSize+32:], raw)
		copy(fo[cilockHdrSize+32+maxPath:], append(append([]byte(nil), raw...), 'x'))
		id := fo[cilockHdrSize+32+2*maxPath+8:]
		copy(id[40:], n.raw)
		ev, err = decodeEvent(fo)
		if err != nil {
			t.Fatal(err)
		}
		if ev.FileOp.Path != want || ev.FileOp.Path2 != pathenc.SanitizePath(append(append([]byte(nil), raw...), 'x')) {
			t.Errorf("fileop paths %q, %q, want %q", ev.FileOp.Path, ev.FileOp.Path2, want)
		}
		if ev.FileOp.Ident.OldName != n.wire {
			t.Errorf("fileop ident name %q, want %q", ev.FileOp.Ident.OldName, n.wire)
		}
		if ev.FileOp.Comm != "mv" {
			t.Errorf("comm %q", ev.FileOp.Comm)
		}

		ex, err := decodeExecveEvent(execEventBytes("x", string(raw), nil, 0))
		if err != nil {
			t.Fatal(err)
		}
		if ex.Filename != want {
			t.Errorf("exec filename %q, want %q", ex.Filename, want)
		}

		if !bytes.Equal(pathenc.UnsanitizePath(ev.FileOp.Path), raw) || pathenc.OSPath(want) != string(raw) {
			t.Errorf("%q does not round-trip to %q", want, raw)
		}
	}
}
