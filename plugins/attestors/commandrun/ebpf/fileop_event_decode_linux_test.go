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
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"
)

// The file_mutation_event layout the kernel emits (#13423): the BTF of the
// built object says struct file_mutation_event is 8840 bytes and pathop_ident
// 552. A decoder that disagrees reads the identity from the wrong bytes and
// every name check fails or, worse, passes on garbage.
func TestFileOpEventLayoutMatchesTheBPFStruct(t *testing.T) {
	if fileMutationEventSize != 8840 {
		t.Fatalf("fileMutationEventSize = %d, the BPF struct is 8840", fileMutationEventSize)
	}
	if pathopIdentSize != 552 {
		t.Fatalf("pathopIdentSize = %d, the BPF struct is 552", pathopIdentSize)
	}
}

func TestDecodeFileOpEventReadsRetAndIdentity(t *testing.T) {
	raw := make([]byte, fileMutationEventSize)
	binary.LittleEndian.PutUint32(raw[0:], EVT_RENAMEAT)
	binary.LittleEndian.PutUint32(raw[16:], 4242)                 // pid
	binary.LittleEndian.PutUint32(raw[64:], KNamePath|KNamePath2) // kname (#13623)
	copy(raw[88:], "src/a\x00")
	copy(raw[88+maxPath:], "src/b\x00")
	retOff := 88 + 2*maxPath
	binary.LittleEndian.PutUint32(raw[retOff:], uint32(0xFFFFFFFE)) // -2, ENOENT
	binary.LittleEndian.PutUint32(raw[retOff+4:], 1)
	id := raw[retOff+8:]
	binary.LittleEndian.PutUint64(id[0:], 11)  // obj ino
	binary.LittleEndian.PutUint64(id[8:], 22)  // old dir ino
	binary.LittleEndian.PutUint64(id[16:], 33) // new dir ino
	binary.LittleEndian.PutUint32(id[24:], 1)
	binary.LittleEndian.PutUint32(id[28:], 2)
	binary.LittleEndian.PutUint32(id[32:], 3)
	binary.LittleEndian.PutUint32(id[36:], PathOpRename)
	copy(id[40:], "a\x00")
	copy(id[40+pathopNameLen:], "b\x00")

	ev, err := decodeFileOpEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Ret != -2 || !ev.IdentOK || ev.PID != 4242 || ev.Path != "src/a" || ev.Path2 != "src/b" || ev.KName != KNamePath|KNamePath2 {
		t.Fatalf("decoded %+v", ev)
	}
	want := PathIdent{Kind: PathOpRename, ObjIno: 11, OldDirIno: 22, NewDirIno: 33, ObjDev: unix.Mkdev(0, 1), OldDirDev: unix.Mkdev(0, 2), NewDirDev: unix.Mkdev(0, 3), OldName: "a", NewName: "b"}
	if ev.Ident != want {
		t.Fatalf("ident %+v, want %+v", ev.Ident, want)
	}
}
