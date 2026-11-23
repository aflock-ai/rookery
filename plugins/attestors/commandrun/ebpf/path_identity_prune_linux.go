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

import "github.com/cilium/ebpf"

// pathIdentityTargets are the kernel functions the #13423 path identity
// fentries attach to, with each one's argument count. A kernel built without
// CONFIG_SECURITY_PATH (no AppArmor or TOMOYO path hooks; Firecracker's
// recommended guest config) has none of them, and one fentry whose target is
// not in the kernel's BTF fails the whole collection load (#15833).
var pathIdentityTargets = map[string]int{
	"security_path_rename": 5,
	"security_path_unlink": 2,
	"security_path_rmdir":  2,
	"security_path_chmod":  2,
	"security_path_link":   3,
}

// prunePathIdentity deletes from spec every tracing program on a path identity
// target, both copies of the name walk included (selectKnameVariant may not
// have run), unless this kernel has all five targets with the argument counts
// the programs were written for. The hooks go together because Open attaches
// all of them or none (TestOpenAttachesAllPathIdentityHooksOrNone): a mutation
// is named only when every kind of mutation is. The attach loop in Open skips
// a hook that is not in the collection, so PathIdentityHooks reports 0, and
// every rename, unlink, rmdir, chmod and link is counted in
// EBPFNamesUnverified instead of recorded: the same gap as hooks that loaded
// and did not attach.
func prunePathIdentity(spec *ebpf.CollectionSpec, funcArgs func(name string) (int, bool)) {
	for target, want := range pathIdentityTargets {
		if n, ok := funcArgs(target); ok && n == want {
			continue
		}
		for name, p := range spec.Programs {
			if _, isPath := pathIdentityTargets[p.AttachTo]; isPath && p.Type == ebpf.Tracing {
				delete(spec.Programs, name)
			}
		}
		return
	}
}
