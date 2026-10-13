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

//go:build linux && amd64

package ebpf

import _ "embed"

// bpfObjBytes is the x86 object, built from bpf/x86/vmlinux.h. Before it was
// committed an amd64 host only had the arm64 object, which always fails CO-RE
// on x86, so it fell to the runtime rebuild (needs clang) or to ptrace.
//
//go:embed bpf/openat_kprobe_x86.bpf.o
var bpfObjBytes []byte
