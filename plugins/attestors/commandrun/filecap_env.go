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
	"fmt"
	"sort"
	"strings"
)

// FileCapEnvRule is how a traced run under file capabilities treats one
// environment variable (docs/design/planned/cilock-file-capabilities.md 3.2).
type FileCapEnvRule struct {
	// Refused: the run stops if the variable is present at all.
	Refused bool
	// Values, when not Refused and non-nil, is every value allowed after
	// strings.ToLower(strings.TrimSpace(v)); any other value is refused.
	Values []string
	// Why is the reason, for the refusal and for the reader of the table.
	Why string
}

// FileCapEnv classifies every environment variable the commandrun module
// reads by name in non-test code. TestFileCapEnvClassifiesEveryRead fails on
// a read that is not here, so a new knob cannot ship unclassified.
var FileCapEnv = map[string]FileCapEnvRule{
	// What eBPF loads, and how.
	"CILOCK_DEV_BPF_OBJECT_PATH":       refused("loads an eBPF object from a path the caller names"),
	"CILOCK_DEV_BPF_REBUILD":           refused("selects the rebuild of the eBPF object, which runs clang from PATH"),
	"CILOCK_DEV_BPF_SKIP_PROGRAMS":     refused("removes programs from the load"),
	"CILOCK_DEV_KNAME_LOOP":            refused("selects an eBPF program variant"),
	"CILOCK_DEV_EBPF_NO_FD_CAPTURE":    refused("development switch on the eBPF consumer"),
	"CILOCK_DEV_DISABLE_SURVIVOR_WALK": refused("development switch on the trace"),
	"CILOCK_DIAGNOSE":                  refused("loads every eBPF program alone, outside the tracer's plan"),
	"CILOCK_OPEN_CAPTURE":              refused("selects which open-capture programs load"),
	"CILOCK_EBPF_EVENTS_RINGBUF_BYTES": refused("sizes a kernel ring buffer"),
	"CILOCK_SN_SHIM":                   refused("marks the seccomp-notify re-exec; only the recorder sets it, and a caller who does would make cilock a shim"),
	"CILOCK_SETTLE_PROBE":              refused("switches an eBPF probe"),
	"CILOCK_TRACING_PREEMPTIBLE":       refused("overrides the kernel preemption answer that picks the hooks"),
	"CILOCK_HASH_WORKERS":              refused("tuning of the trace's hashers"),
	// fanotify.
	"CILOCK_FANOTIFY_MAX_DIGESTS":  refused("tuning of the fanotify handler"),
	"CILOCK_CLOSE_WRITE_CAP":       refused("tuning of the fanotify handler"),
	"CILOCK_FANO_IGNORE_ONCE":      refused("changes which fanotify marks are placed"),
	"COMMANDRUN_TEST_TRACING_HOST": refused("test switch that permits host-wide tracing marks"),
	// ptrace and accounting.
	"CILOCK_PTRACE_STATS":         refused("writes a file at a path the caller names"),
	"CILOCK_PTRACE_ASYNC_HASH":    refused("tuning of the ptrace tracer"),
	"CILOCK_PTRACE_IOURING":       refused("tuning of the ptrace tracer"),
	"CILOCK_PTRACE_OPENAT2":       refused("tuning of the ptrace tracer"),
	"CILOCK_TRACE_OVERHEAD_STATS": refused("turns on kernel-wide BPF run statistics"),
	"CILOCK_TRACEE_USER":          refused("chooses the build's user, which needs root"),
	// Modes: cilock's own fixed behaviours, never a program.
	"CILOCK_TRACE_MODE":                {Values: []string{"", "auto", "ebpf", "ptrace"}, Why: "the tracer backend"},
	"CILOCK_FANOTIFY":                  {Values: []string{"", "auto", "1", "on", "0", "off"}, Why: "whether fanotify is used or required"},
	"CILOCK_COMMAND_RUN_SKELETON_NEXT": {Values: []string{"", "0", "1"}, Why: "which of two fixed command-run skeleton shapes is signed"},
	"CILOCK_FSVERITY":                  {Values: []string{"", "auto", "1", "on", "0", "off"}, Why: "whether products are fs-verity sealed"},
	// Not knobs.
	"SUDO_UID":                {Why: "read only when cilock is root, which file capabilities are not"},
	"SUDO_GID":                {Why: "read only when cilock is root, which file capabilities are not"},
	"PATHEXT":                 {Why: "Windows program lookup"},
	"KUBERNETES_SERVICE_HOST": {Why: "presence only, recorded as a container indicator in _meta.host"},
	"TRFUZZ_CHILD":            {Why: "internal/trfuzz, linked only into cmd/trfuzzrun, never into cilock"},
	// The macOS read scope's dependency roots (sandbox_files_darwin.go
	// dependencyReadRoots). Read only on darwin, which has no file
	// capabilities; each only widens which reads are reported.
	"HOME":             {Why: "darwin read scope: the home directory's dependency caches"},
	"npm_config_cache": {Why: "darwin read scope: npm's cache root"},
	"NPM_CONFIG_CACHE": {Why: "darwin read scope: npm's cache root"},
	"PIP_CACHE_DIR":    {Why: "darwin read scope: pip's cache root"},
	"GRADLE_USER_HOME": {Why: "darwin read scope: gradle's cache root"},
	"GOMODCACHE":       {Why: "darwin read scope: the Go module cache"},
	"GOPATH":           {Why: "darwin read scope: the Go module cache under GOPATH"},
	"CARGO_HOME":       {Why: "darwin read scope: cargo's registry root"},
	"JAVA_HOME":        {Why: "darwin read scope: the JDK's root"},
	"GOROOT":           {Why: "darwin read scope: the Go toolchain's root"},
}

// fileCapEnvAliases are the deprecated names the cilock CLI copies onto
// refused variables (cli/run.go warnLegacyDiagnosticEnv).
var fileCapEnvAliases = []string{
	"CILOCK_BPF_OBJECT_PATH", "CILOCK_BPF_REBUILD", "CILOCK_BPF_SKIP_PROGRAMS",
	"CILOCK_BPF_DIAGNOSE", "CILOCK_EBPF_DEBUG",
}

func refused(why string) FileCapEnvRule { return FileCapEnvRule{Refused: true, Why: why} }

// FileCapEnvError is the refusal of a traced run under file capabilities
// whose environment sets a refused variable or a mode to a value outside its
// list, naming every one; nil when the environment is clean.
func FileCapEnvError(lookup func(string) (string, bool)) error {
	names := make([]string, 0, len(FileCapEnv)+len(fileCapEnvAliases))
	for n := range FileCapEnv {
		names = append(names, n)
	}
	names = append(names, fileCapEnvAliases...)
	sort.Strings(names)
	var bad []string
	for _, n := range names {
		v, ok := lookup(n)
		if !ok {
			continue
		}
		rule, known := FileCapEnv[n]
		switch {
		case !known || rule.Refused:
			why := "a deprecated name for a refused variable"
			if known {
				why = rule.Why
			}
			bad = append(bad, fmt.Sprintf("%s (%s)", n, why))
		case rule.Values != nil:
			norm := strings.ToLower(strings.TrimSpace(v))
			allowed := false
			for _, a := range rule.Values {
				allowed = allowed || norm == a
			}
			if !allowed {
				bad = append(bad, fmt.Sprintf("%s=%q (allowed: %s)", n, v, strings.Join(rule.Values, ", ")))
			}
		}
	}
	if len(bad) == 0 {
		return nil
	}
	return fmt.Errorf("cilock is running from file capabilities, so a traced run refuses environment that changes "+
		"what the tracer loads: %s. Unset them, or run cilock without file capabilities", strings.Join(bad, "; "))
}
