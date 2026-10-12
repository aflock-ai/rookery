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
	"testing"

	cebpf "github.com/cilium/ebpf"
)

// TestEmbeddedObjectParses checks the committed openat_kprobe.bpf.o as the
// consumer reads it, with no privilege: the ELF must parse into a collection
// that carries the drop-counter map userspace reads (#12493), the events ring
// and programs. Handing it to the verifier needs CAP_BPF and a kernel, so that
// half lives in the merge-queue ring (embedded_object_load_mq_linux_test.go).
func TestEmbeddedObjectParses(t *testing.T) {
	spec := embeddedObjectSpec(t)
	if spec.Maps["ringbuf_drops"] == nil {
		t.Fatal("embedded object has no ringbuf_drops map; the drop counters userspace reads are gone")
	}
	if spec.Maps["events"] == nil {
		t.Fatal("embedded object has no events ring")
	}
	if len(spec.Programs) == 0 {
		t.Fatal("embedded object has no programs")
	}
}

func embeddedObjectSpec(t *testing.T) *cebpf.CollectionSpec {
	t.Helper()
	spec, err := cebpf.LoadCollectionSpecFromReader(bytes.NewReader(bpfObjBytes))
	if err != nil {
		t.Fatalf("embedded object does not parse: %v", err)
	}
	return spec
}
