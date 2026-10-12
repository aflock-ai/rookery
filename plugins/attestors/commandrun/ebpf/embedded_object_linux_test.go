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
	"errors"
	"testing"

	cebpf "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// TestEmbeddedObjectParsesAndLoads checks the committed openat_kprobe.bpf.o
// as the consumer uses it. The ELF must parse into a collection that carries
// the drop-counter map the userspace side reads (#12493); that part needs no
// privilege. Then the programs are handed to the verifier: a rejection is a
// failure, because a rebuilt object that does not load is a tracer that
// silently falls back. Only a missing capability or a CO-RE mismatch with
// this kernel's BTF is a skip.
func TestEmbeddedObjectParsesAndLoads(t *testing.T) {
	spec, err := cebpf.LoadCollectionSpecFromReader(bytes.NewReader(bpfObjBytes))
	if err != nil {
		t.Fatalf("embedded object does not parse: %v", err)
	}
	if spec.Maps["ringbuf_drops"] == nil {
		t.Fatal("embedded object has no ringbuf_drops map; the drop counters userspace reads are gone")
	}
	if spec.Maps["events"] == nil {
		t.Fatal("embedded object has no events ring")
	}
	if len(spec.Programs) == 0 {
		t.Fatal("embedded object has no programs")
	}

	coll, err := cebpf.NewCollection(spec)
	if err != nil {
		switch {
		case errors.Is(err, unix.EPERM), errors.Is(err, unix.EACCES), errors.Is(err, cebpf.ErrNotSupported):
			t.Skipf("cannot load BPF programs here: %v", err)
		case looksLikeCOREFailure(err):
			t.Skipf("embedded object does not relocate against this kernel's BTF (the consumer rebuilds in that case): %v", err)
		}
		t.Fatalf("verifier rejected the embedded object: %s", verboseErr(err))
	}
	coll.Close()
	t.Logf("verifier accepted %d programs", len(spec.Programs))
}
