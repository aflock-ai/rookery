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

// knameLoopSuffix names the bpf_loop copy of a security_path hook in the BPF
// object: the in-line hook under its own name, its bpf_loop copy under
// name+"_bl" (see kname_variant_linux.go). It lives outside the Linux-only file
// because the object tests, which build everywhere, read the committed object.
const knameLoopSuffix = "_bl"
