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
	"testing"
)

// pathProgramsOf is the embedded object's tracing programs on a path identity
// target, by program name.
func pathProgramsOf(t *testing.T) map[string]string {
	t.Helper()
	spec := embeddedObjectSpecBothVariants(t)
	out := map[string]string{}
	for name, p := range spec.Programs {
		if _, ok := pathIdentityTargets[p.AttachTo]; ok {
			out[name] = p.AttachTo
		}
	}
	return out
}

// The embedded object carries both copies (in-line and bpf_loop walk) of all
// five path identity hooks, each named by its kernel target: the pruning keys
// on AttachTo, so a hook it cannot see would still fail the load (#15833).
func TestEveryPathIdentityHookIsKeyedByItsTarget(t *testing.T) {
	got := pathProgramsOf(t)
	for _, name := range pathIdentityPrograms {
		for _, n := range []string{name, name + knameLoopSuffix} {
			if _, ok := got[n]; !ok {
				t.Errorf("%s is not a tracing program on a path identity target (have %v)", n, got)
			}
		}
	}
	if len(got) != 2*len(pathIdentityPrograms) {
		t.Errorf("path identity programs = %v, want the %d hooks in two copies", got, len(pathIdentityPrograms))
	}
}

// linuxPathHookArgs are the five hooks' parameter counts as include/linux/security.h
// declares them (CONFIG_SECURITY_PATH), written out apart from
// pathIdentityTargets so a wrong count there cannot keep this test green.
var linuxPathHookArgs = map[string]int{
	"security_path_rename": 5, // old_dir, old_dentry, new_dir, new_dentry, flags
	"security_path_unlink": 2, // dir, dentry
	"security_path_rmdir":  2, // dir, dentry
	"security_path_chmod":  2, // path, mode
	"security_path_link":   3, // old_dentry, new_dir, new_dentry
}

func linuxArgs(fn string) (int, bool) { n, ok := linuxPathHookArgs[fn]; return n, ok }

// A kernel without CONFIG_SECURITY_PATH has no security_path_* in its BTF:
// every path identity program goes, and nothing else does, so the rest of the
// object still loads. A kernel that has them keeps every copy. One that lacks
// a single target, or declares one with another signature, loses all five,
// since Open attaches them all or none.
func TestPrunePathIdentityDropsTheHooksTogetherWhenTheKernelLacksOne(t *testing.T) {
	paths := pathProgramsOf(t)
	allPathTargets := map[string]bool{}
	for target := range pathIdentityTargets {
		allPathTargets[target] = true
	}
	for name, c := range map[string]struct {
		args   func(string) (int, bool)
		absent map[string]bool // targets whose programs must go
	}{
		"no CONFIG_SECURITY_PATH": {
			args:   func(string) (int, bool) { return 0, false },
			absent: allPathTargets,
		},
		"every hook present": {
			args:   linuxArgs,
			absent: map[string]bool{},
		},
		"security_path_chmod with another arity": {
			args: func(fn string) (int, bool) {
				if fn == "security_path_chmod" {
					return 3, true
				}
				return linuxArgs(fn)
			},
			absent: allPathTargets,
		},
		"only security_path_link missing": {
			args: func(fn string) (int, bool) {
				if fn == "security_path_link" {
					return 0, false
				}
				return linuxArgs(fn)
			},
			absent: allPathTargets,
		},
	} {
		spec := embeddedObjectSpecBothVariants(t)
		before := len(spec.Programs)
		prunePathIdentity(spec, c.args)
		dropped := 0
		for prog, target := range paths {
			_, kept := spec.Programs[prog]
			if kept == c.absent[target] {
				t.Errorf("%s: %s (on %s) kept = %v", name, prog, target, kept)
			}
			if !kept {
				dropped++
			}
		}
		if before-len(spec.Programs) != dropped {
			t.Errorf("%s: %d programs pruned, %d of them path identity hooks: something else went", name, before-len(spec.Programs), dropped)
		}
	}
}
