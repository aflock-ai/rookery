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

// Command run is the P0 FEASIBILITY HARNESS for the resident eBPF tracer
// (docs/design/planned/resident-tracer.md section 9, tracking #17131). It is
// throwaway measurement code, not product code: nothing in cilock or the
// plugins imports it, it is in no go.work, and it never ships.
//
// It is built as a single static linux/amd64 binary named "run" so it can be
// the payload of a tracer-forge Firecracker microVM, which executes
// "./run <outdir>" as root (see ~/.claude/skills/tracer-forge). With only an
// outdir it runs every P0 item in order and writes one JSON file per item:
//
//	e-targets.json   (e) the embedded object's attach targets and where each resolves
//	a-*.json         (a) kernel-reported program tags vs tags computed with no capabilities
//	b-client-*.json  (b) fds passed over SCM_RIGHTS to a process with no capabilities
//	c-bench.json     (c) per-bit emit loop and map-in-map lookup cost
//	d-*.json         (d) SIGKILL of a link-holding loader, pinned and unpinned,
//	                 inside and outside a pid namespace (control case last)
//
// The other subcommands are the re-exec targets of that orchestration
// (helper, client, tags-root, tags-offline, dhelper, dadopt, rcuprobe).
//
// Build (from this directory):
//
//	GOWORK=off CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o <payload>/run .
//	cp ../../plugins/attestors/commandrun/ebpf/bpf/openat_kprobe_x86.bpf.o <payload>/
//
// Run on a forge kernel:
//
//	~/.claude/skills/tracer-forge/scripts/fc/run --box mint-hz-02 --vcpus 4 --mem 4096 \
//	    --timeout 2400 --fetch <dir> 6.1 <payload>
package main
