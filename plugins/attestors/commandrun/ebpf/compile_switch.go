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

package ebpf

import (
	"os"
	"strings"
)

// EnvVarBPFCompile is the hardening switch on the eBPF rebuild. When the
// embedded object does not load on the host's kernel, cilock compiles it again
// from the embedded source with the clang and bpftool it finds on PATH and
// loads the result with the tracer's privileges. "off" forbids that: the load
// failure stands and the tracer falls back as it does on a host with no clang.
// Unset, empty, "on", "1" or "true" leaves the rebuild allowed. Any other
// value is read as off, so a mistyped setting never compiles.
//
// Under file capabilities the rebuild is already off whatever this says
// (RebuildAllowed); for a root or sudo tracer this switch is the only thing
// that forbids it.
const EnvVarBPFCompile = "CILOCK_BPF_COMPILE"

// EnvVarDevBPFRebuild is the name the switch had as a development knob. It is
// still read, when EnvVarBPFCompile is not set, for one minor release, with
// the meaning it had (only the literal "off" forbids); the cilock CLI warns
// when it is set (design CLI-10).
const EnvVarDevBPFRebuild = "CILOCK_DEV_BPF_REBUILD"

// compileSwitchedOff reports whether the environment forbids the rebuild and
// the variable that said so. EnvVarBPFCompile wins when both are present.
func compileSwitchedOff(lookupEnv func(string) (string, bool)) (off bool, by string) {
	for _, name := range []string{EnvVarBPFCompile, EnvVarDevBPFRebuild} {
		v, ok := lookupEnv(name)
		if !ok {
			continue
		}
		if name == EnvVarDevBPFRebuild {
			// The old name keeps the reading it always had: only the
			// literal "off" forbids, so no setting changes meaning while
			// the alias lasts.
			return v == "off", offBy(v == "off", name)
		}
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "", "on", "1", "true":
			return false, ""
		}
		return true, name
	}
	return false, ""
}

func offBy(off bool, name string) string {
	if off {
		return name
	}
	return ""
}

// CompileSwitchedOff is compileSwitchedOff over the process environment.
func CompileSwitchedOff() (off bool, by string) { return compileSwitchedOff(os.LookupEnv) }
