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
	"errors"
	"io/fs"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
)

// V02Host is `_meta.host`: the kernel and process context the trace ran in,
// read back once before the build starts (docs/design/planned/
// trace-overhead-accounting.md, "Tracer host context"). Additive under v0.2:
// absent unless a traced run wrote it.
//
// Every value is a read-back. One that could not be read is absent, never
// zero or empty, and its dotted name is a key of Unreadable. Nothing here
// names the host or a user: uname's nodename is never read and the boot
// cmdline is allowlisted.
type V02Host struct {
	Kernel     *V02HostKernel    `json:"kernel,omitempty"`
	Sysctl     map[string]int    `json:"sysctl,omitempty"`
	Cilock     *V02HostCilock    `json:"cilock,omitempty"`
	Unreadable map[string]string `json:"unreadable,omitempty"`
}

type V02HostKernel struct {
	Sysname            string            `json:"sysname,omitempty"`
	Release            string            `json:"release,omitempty"`
	Version            string            `json:"version,omitempty"`
	Machine            string            `json:"machine,omitempty"`
	Cmdline            map[string]string `json:"cmdline,omitempty"`
	CmdlineOtherParams *int              `json:"cmdlineOtherParams,omitempty"`
	Lockdown           string            `json:"lockdown,omitempty"`
	LSM                []string          `json:"lsm,omitempty"`
	BTF                *bool             `json:"btf,omitempty"`
	SeccompActions     []string          `json:"seccompActions,omitempty"`
}

type V02HostCilock struct {
	Version  string `json:"version,omitempty"`
	Revision string `json:"revision,omitempty"`
	Modified *bool  `json:"modified,omitempty"`
}

// hostSource is what the collector reads, so a test can hand it any host.
type hostSource struct {
	linux    bool
	readFile func(name string) ([]byte, error)
	stat     func(name string) error
	uname    func() (sysname, release, version, machine string, err error)
}

// hostSysctls are read from /proc/sys as integers.
var hostSysctls = []string{
	"kernel.unprivileged_bpf_disabled", "kernel.perf_event_paranoid", "kernel.kptr_restrict",
	"kernel.bpf_stats_enabled", "kernel.yama.ptrace_scope", "net.core.bpf_jit_enable", "net.core.bpf_jit_harden",
}

// cmdlineAllowed are the boot parameters recorded with their value. The key
// must match exactly: a prefix or a case variant is another parameter.
var cmdlineAllowed = map[string]bool{
	"mitigations": true, "nosmt": true, "spectre_v2": true, "spectre_v2_user": true, "pti": true,
	"retbleed": true, "spec_store_bypass_disable": true, "lockdown": true, "lsm": true, "security": true,
	"selinux": true, "enforcing": true, "apparmor": true, "audit": true, "ima_policy": true,
	"ima_appraise": true, "module.sig_enforce": true, "init_on_alloc": true, "init_on_free": true,
	"isolcpus": true, "nohz_full": true, "preempt": true, "transparent_hugepage": true, "bpf_jit_harden": true,
}

// cmdlineValueOK bounds an allowlisted parameter's value: a boot loader can
// put anything after the '=', and a value that is not a short setting is not
// recorded.
var cmdlineValueOK = regexp.MustCompile(`^[A-Za-z0-9,._:=+-]{0,64}$`)

// collectHost reads the host context. It never fails: what it cannot read
// is named in Unreadable.
func collectHost(src hostSource) *V02Host {
	h := &V02Host{Cilock: cilockBuild(), Unreadable: map[string]string{}}
	if !src.linux {
		h.Unreadable["kernel"] = "not linux"
		return h
	}
	c := hostCollector{src: src, h: h}
	c.kernel()
	c.sysctls()
	if len(h.Unreadable) == 0 {
		h.Unreadable = nil
	}
	return h
}

type hostCollector struct {
	src hostSource
	h   *V02Host
}

// read returns the trimmed file, or records name as unreadable.
func (c hostCollector) read(name, path string) (string, bool) {
	b, err := c.src.readFile(path)
	if err != nil {
		c.h.Unreadable[name] = errnoText(err)
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}

// exists distinguishes a missing file (false) from one cilock could not look at.
func (c hostCollector) exists(name, path string) *bool {
	err := c.src.stat(path)
	switch {
	case err == nil:
		t := true
		return &t
	case errors.Is(err, fs.ErrNotExist):
		f := false
		return &f
	default:
		c.h.Unreadable[name] = errnoText(err)
		return nil
	}
}

func (c hostCollector) kernel() {
	k := &V02HostKernel{}
	if sys, rel, ver, mach, err := c.src.uname(); err == nil {
		k.Sysname, k.Release, k.Version, k.Machine = sys, rel, ver, mach
	} else {
		c.h.Unreadable["kernel.uname"] = errnoText(err)
	}
	if s, ok := c.read("kernel.cmdline", "/proc/cmdline"); ok {
		k.Cmdline, k.CmdlineOtherParams = allowlistCmdline(s)
	}
	if s, ok := c.read("kernel.lockdown", "/sys/kernel/security/lockdown"); ok {
		k.Lockdown = bracketed(s)
	}
	if s, ok := c.read("kernel.lsm", "/sys/kernel/security/lsm"); ok && s != "" {
		k.LSM = strings.Split(s, ",")
	}
	k.BTF = c.exists("kernel.btf", "/sys/kernel/btf/vmlinux")
	if s, ok := c.read("kernel.seccompActions", "/proc/sys/kernel/seccomp/actions_avail"); ok {
		k.SeccompActions = strings.Fields(s)
	}
	c.h.Kernel = k
}

func (c hostCollector) sysctls() {
	for _, name := range hostSysctls {
		s, ok := c.read("sysctl."+name, "/proc/sys/"+strings.ReplaceAll(name, ".", "/"))
		if !ok {
			continue
		}
		n, err := strconv.Atoi(s)
		if err != nil {
			c.h.Unreadable["sysctl."+name] = "not an integer"
			continue
		}
		if c.h.Sysctl == nil {
			c.h.Sysctl = map[string]int{}
		}
		c.h.Sysctl[name] = n
	}
}

// allowlistCmdline keeps the allowlisted parameters, and counts the rest.
func allowlistCmdline(s string) (map[string]string, *int) {
	kept := map[string]string{}
	other := 0
	for _, tok := range cmdlineTokens(s) {
		key, val, _ := strings.Cut(tok, "=")
		if !cmdlineAllowed[key] || !cmdlineValueOK.MatchString(val) {
			other++
			continue
		}
		kept[key] = val
	}
	if len(kept) == 0 {
		kept = nil
	}
	return kept, &other
}

// cmdlineTokens splits a kernel cmdline the way the kernel does: on
// whitespace, except inside double quotes.
func cmdlineTokens(s string) []string {
	var out []string
	var b strings.Builder
	quoted := false
	for _, r := range s {
		switch {
		case r == '"':
			quoted = !quoted
			b.WriteRune(r)
		case !quoted && (r == ' ' || r == '\t' || r == '\n'):
			if b.Len() > 0 {
				out = append(out, b.String())
				b.Reset()
			}
		default:
			b.WriteRune(r)
		}
	}
	if b.Len() > 0 {
		out = append(out, b.String())
	}
	return out
}

// bracketed is the [active] word of a sysfs choice file, or "" when none is marked.
func bracketed(s string) string {
	i := strings.IndexByte(s, '[')
	j := strings.IndexByte(s, ']')
	if i < 0 || j <= i {
		return ""
	}
	return s[i+1 : j]
}

// errnoText is an error's errno text without the path it was reading.
func errnoText(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

func cilockBuild() *V02HostCilock {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return nil
	}
	c := &V02HostCilock{Version: bi.Main.Version}
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			c.Revision = s.Value
		case "vcs.modified":
			m := s.Value == "true"
			c.Modified = &m
		}
	}
	return c
}
