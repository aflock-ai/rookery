// Copyright 2026 TestifySec, Inc.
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

package commandrun

import (
	"maps"
	"runtime"
	"slices"
	"strings"
)

// WithCommandEnv sets variables in the wrapped command's environment only.
// cilock's own process, and so the signer and every other attestor (git runs
// `git status` with cilock's environment), never sees them: a name such as
// XDG_CONFIG_HOME can change what the command does without changing what the
// git attestor records (#25802). A name here replaces the same name in
// cilock's environment. The CI OIDC scrub and the signer-credential
// withholding run after it, so it cannot hand the step what they withhold.
func WithCommandEnv(env map[string]string) Option {
	return func(cr *CommandRun) {
		cr.commandEnv = maps.Clone(env)
	}
}

// commandEnvPairs is WithCommandEnv's variables as NAME=value, in name order.
func (rc *CommandRun) commandEnvPairs() []string {
	names := slices.Sorted(maps.Keys(rc.commandEnv))
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = n + "=" + rc.commandEnv[n]
	}
	return out
}

// withCommandEnv returns base with WithCommandEnv's variables laid over it.
// base is not modified. On Windows a name matches without regard to case, as
// that environment does.
func (rc *CommandRun) withCommandEnv(base []string) []string {
	if len(rc.commandEnv) == 0 {
		return base
	}
	replaced := func(name string) bool {
		for n := range rc.commandEnv {
			if n == name || (runtime.GOOS == "windows" && strings.EqualFold(n, name)) {
				return true
			}
		}
		return false
	}
	out := make([]string, 0, len(base)+len(rc.commandEnv))
	for _, kv := range base {
		if name, _, _ := strings.Cut(kv, "="); !replaced(name) {
			out = append(out, kv)
		}
	}
	return append(out, rc.commandEnvPairs()...)
}
