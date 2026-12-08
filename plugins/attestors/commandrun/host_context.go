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
	"math/bits"
	"os"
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
// names the host or a user: uname's nodename is never read, the cgroup path
// is not recorded, the cmdline is allowlisted, and environment variables
// are recorded by presence only.
type V02Host struct {
	Kernel         *V02HostKernel    `json:"kernel,omitempty"`
	Sysctl         map[string]int    `json:"sysctl,omitempty"`
	CPU            *V02HostCPU       `json:"cpu,omitempty"`
	Cgroup         *V02HostCgroup    `json:"cgroup,omitempty"`
	Process        *V02HostProcess   `json:"process,omitempty"`
	Virtualization *V02HostVirt      `json:"virtualization,omitempty"`
	Tracer         *V02HostTracer    `json:"tracer,omitempty"`
	Tracee         *V02HostTracee    `json:"tracee,omitempty"`
	Cilock         *V02HostCilock    `json:"cilock,omitempty"`
	Unreadable     map[string]string `json:"unreadable,omitempty"`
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

type V02HostCPU struct {
	OnlineSet string `json:"onlineSet,omitempty"`
	Affinity  int    `json:"affinity,omitempty"`
	Model     string `json:"model,omitempty"`
}

type V02HostCgroup struct {
	// Unified is cgroup v2 (the unified hierarchy) being mounted.
	Unified   *bool  `json:"unified,omitempty"`
	CPUMax    string `json:"cpuMax,omitempty"`
	MemoryMax string `json:"memoryMax,omitempty"`
}

type V02HostProcess struct {
	// A pointer so that no capabilities ([]) is told apart from unread (absent).
	CapEffective *[]string `json:"capEffective,omitempty"`
	CapPermitted *[]string `json:"capPermitted,omitempty"`
	SeccompMode  *int      `json:"seccompMode,omitempty"`
	NoNewPrivs   *bool     `json:"noNewPrivs,omitempty"`
}

type V02HostVirt struct {
	Hypervisor *bool  `json:"hypervisor,omitempty"`
	DMIVendor  string `json:"dmiVendor,omitempty"`
	DMIProduct string `json:"dmiProduct,omitempty"`
	// Container is every indicator found; [] when none was.
	Container []string `json:"container"`
}

// V02HostTracer says which backend traced the build and why it was the one.
type V02HostTracer struct {
	Backend   string `json:"backend,omitempty"`
	Requested string `json:"requested,omitempty"`
	Reason    string `json:"reason,omitempty"`
	// Privilege is present when the tracer ran from Linux file capabilities.
	Privilege *V02HostTracerPrivilege `json:"privilege,omitempty"`
}

// V02HostTracerPrivilege records a tracer that ran from file capabilities
// (docs/design/planned/cilock-file-capabilities.md 2.5). Permitted is the set
// the kernel gave cilock at exec; KeptPastSetup is what the drop before the
// build kept, only to leave the build's mount namespace; Threads is how many
// threads the last drop read back, each with nothing effective, inheritable
// or ambient; Retained is the permitted set some of them still held then
// (the drops are per thread, so cilock's other threads keep it, and nothing
// raises it there after the first drop); ForkThreadDropped is true only when
// the final drop to nothing read back on the thread the build forked from;
// Dropped keeps its first meaning, true only when the final drop read back
// every set empty (bounding included) and no_new_privs on every thread, so a
// traced run whose other threads retain their permitted set records it
// false. Absent when cilock ran as root, under sudo, or with no capabilities.
//
// ForkThreadDropped is a pointer only so the compat skeleton can leave it out
// (cilock 4.10.0 does not know it, #25439): a producer always sets it, so the
// wire carries true or false exactly as it did when the field was a bool.
type V02HostTracerPrivilege struct {
	Source            string    `json:"source"`
	Permitted         *[]string `json:"permitted,omitempty"`
	KeptPastSetup     *[]string `json:"keptPastSetup,omitempty"`
	Threads           int       `json:"threads,omitempty"`
	Retained          *[]string `json:"retained,omitempty"`
	ForkThreadDropped *bool     `json:"forkThreadDropped,omitempty"`
	Dropped           bool      `json:"dropped"`
}

// Values of V02HostTracee.Drop.
const (
	// TraceeDropNone: cilock was not root and held no capabilities, so the
	// build has cilock's own uid and nothing more.
	TraceeDropNone = "none"
	// TraceeDropAmbient: cilock was not root and held capabilities its parent
	// gave it, not file capabilities (systemd AmbientCapabilities=, setpriv or
	// capsh --ambient-caps). The ambient set survives a non-root exec, so the
	// build keeps cilock's uid and starts with every set empty, an empty
	// bounding set and no_new_privs, read back as for root-capless (#25179).
	TraceeDropAmbient = "ambient"
	// TraceeDropSudo: root under sudo; the build runs as SUDO_UID:SUDO_GID,
	// under setpriv --no-new-privs when setpriv is on PATH, with the same empty
	// bounding, inheritable and ambient sets and no_new_privs as the others.
	TraceeDropSudo = "sudo"
	// TraceeDropRootCapless: root without a sudo invoker; the build keeps uid 0
	// and execs with no capabilities, an empty bounding set and no_new_privs.
	TraceeDropRootCapless = "root-capless"
	// TraceeDropUser: CILOCK_TRACEE_USER=<uid>:<gid>; the build runs as that
	// uid and gid with no supplementary groups, no capabilities and
	// no_new_privs.
	TraceeDropUser = "user"
	// TraceeDropInherited: CILOCK_TRACEE_USER=inherit; the build holds
	// cilock's uid and every capability cilock has (process.capEffective).
	TraceeDropInherited = "inherited"
	// TraceeDropFileCap: cilock ran from file capabilities as the invoking
	// user; the build keeps that uid and starts with every set empty, an
	// empty bounding set and no_new_privs (tracer.privilege).
	TraceeDropFileCap = "file-capabilities"
)

// V02HostTracee is what the traced build was started with, so a verifier can
// tell a build that could reach the tracer from one that could not. Drop
// names the rule; UID and GID are the credential the build started with. For
// root-capless, user and sudo, the capability sets and noNewPrivs are read back
// from the thread the build was forked from, after the drop, and the build
// inherits them at the fork. Absent on an untraced run and from a producer
// older than the field: a policy must read absent as inherited, never as
// dropped.
type V02HostTracee struct {
	Drop           string    `json:"drop"`
	UID            *uint32   `json:"uid,omitempty"`
	GID            *uint32   `json:"gid,omitempty"`
	CapBounding    *[]string `json:"capBounding,omitempty"`
	CapInheritable *[]string `json:"capInheritable,omitempty"`
	CapAmbient     *[]string `json:"capAmbient,omitempty"`
	NoNewPrivs     *bool     `json:"noNewPrivs,omitempty"`
	// Exec is the build's own sets, read from /proc/<pid>/status once its
	// execve had returned. Absent when it could not be read (a build that
	// exited first), with the reason in _meta.host.unreadable["tracee.exec"].
	Exec *V02HostTraceeExec `json:"exec,omitempty"`
}

// V02HostTraceeExec is the traced build's capability sets after its exec.
type V02HostTraceeExec struct {
	CapPermitted   *[]string `json:"capPermitted"`
	CapEffective   *[]string `json:"capEffective"`
	CapInheritable *[]string `json:"capInheritable"`
	CapAmbient     *[]string `json:"capAmbient"`
	CapBounding    *[]string `json:"capBounding"`
	NoNewPrivs     *bool     `json:"noNewPrivs"`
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
	affinity func() (int, error)
	getenv   func(string) (string, bool)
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

// hostLabelOK bounds a firmware or CPU label: printable ASCII, at most 96.
var hostLabelOK = regexp.MustCompile(`^[ -~]{1,96}$`)

// containerWordOK bounds /run/systemd/container, which names the manager
// ("docker", "podman", "lxc") in one word.
var containerWordOK = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

// capNames are the Linux capability numbers' names (linux/capability.h).
var capNames = []string{
	"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL",
	"CAP_SETGID", "CAP_SETUID", "CAP_SETPCAP", "CAP_LINUX_IMMUTABLE", "CAP_NET_BIND_SERVICE",
	"CAP_NET_BROADCAST", "CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_IPC_LOCK", "CAP_IPC_OWNER", "CAP_SYS_MODULE",
	"CAP_SYS_RAWIO", "CAP_SYS_CHROOT", "CAP_SYS_PTRACE", "CAP_SYS_PACCT", "CAP_SYS_ADMIN", "CAP_SYS_BOOT",
	"CAP_SYS_NICE", "CAP_SYS_RESOURCE", "CAP_SYS_TIME", "CAP_SYS_TTY_CONFIG", "CAP_MKNOD", "CAP_LEASE",
	"CAP_AUDIT_WRITE", "CAP_AUDIT_CONTROL", "CAP_SETFCAP", "CAP_MAC_OVERRIDE", "CAP_MAC_ADMIN",
	"CAP_SYSLOG", "CAP_WAKE_ALARM", "CAP_BLOCK_SUSPEND", "CAP_AUDIT_READ", "CAP_PERFMON", "CAP_BPF",
	"CAP_CHECKPOINT_RESTORE",
}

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
	c.cpu()
	c.cgroup()
	c.process()
	c.virt()
	if len(h.Unreadable) == 0 {
		h.Unreadable = nil
	}
	return h
}

type hostCollector struct {
	src hostSource
	h   *V02Host
}

// label reads a short vendor-set string. Firmware fields are free text an
// operator can set, so anything but a short printable label is not recorded.
func (c hostCollector) label(name, path string) string {
	s, ok := c.read(name, path)
	if !ok {
		return ""
	}
	switch {
	case s == "":
		c.h.Unreadable[name] = "empty"
	case !hostLabelOK.MatchString(s):
		c.h.Unreadable[name] = "unexpected value"
	default:
		return s
	}
	return ""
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

func (c hostCollector) cpu() {
	cpu := &V02HostCPU{}
	if s, ok := c.read("cpu.onlineSet", "/sys/devices/system/cpu/online"); ok {
		cpu.OnlineSet = s
	}
	if n, err := c.src.affinity(); err == nil {
		cpu.Affinity = n
	} else {
		c.h.Unreadable["cpu.affinity"] = errnoText(err)
	}
	if s, ok := c.read("cpu.model", "/proc/cpuinfo"); ok {
		cpu.Model = cpuinfoField(s, "model name")
		if cpu.Model == "" {
			cpu.Model = cpuinfoField(s, "CPU part")
		}
		switch {
		case cpu.Model == "":
			c.h.Unreadable["cpu.model"] = "no such line"
		case !hostLabelOK.MatchString(cpu.Model):
			cpu.Model = ""
			c.h.Unreadable["cpu.model"] = "unexpected value"
		}
		if flags := cpuinfoField(s, "flags"); flags != "" {
			hv := strings.Contains(" "+flags+" ", " hypervisor ")
			c.virtualization().Hypervisor = &hv
		}
	}
	c.h.CPU = cpu
}

func (c hostCollector) cgroup() {
	cg := &V02HostCgroup{Unified: c.exists("cgroup.unified", "/sys/fs/cgroup/cgroup.controllers")}
	if s, ok := c.read("cgroup.path", "/proc/self/cgroup"); ok {
		for _, line := range strings.Split(s, "\n") {
			rest, found := strings.CutPrefix(line, "0::")
			if !found || strings.Contains(rest, "..") {
				continue
			}
			dir := "/sys/fs/cgroup" + strings.TrimSuffix(rest, "/")
			if v, ok := c.read("cgroup.cpuMax", dir+"/cpu.max"); ok {
				cg.CPUMax = v
			}
			if v, ok := c.read("cgroup.memoryMax", dir+"/memory.max"); ok {
				cg.MemoryMax = v
			}
		}
	}
	c.h.Cgroup = cg
}

func (c hostCollector) process() {
	s, ok := c.read("process", "/proc/self/status")
	if !ok {
		return
	}
	p := &V02HostProcess{}
	for _, line := range strings.Split(s, "\n") {
		key, val, _ := strings.Cut(line, ":")
		val = strings.TrimSpace(val)
		switch key {
		case "CapEff":
			p.CapEffective = c.caps("process.capEffective", val)
		case "CapPrm":
			p.CapPermitted = c.caps("process.capPermitted", val)
		case "Seccomp":
			if n, err := strconv.Atoi(val); err == nil {
				p.SeccompMode = &n
			}
		case "NoNewPrivs":
			if n, err := strconv.Atoi(val); err == nil {
				b := n != 0
				p.NoNewPrivs = &b
			}
		}
	}
	for name, got := range map[string]bool{"process.capEffective": p.CapEffective != nil, "process.capPermitted": p.CapPermitted != nil} {
		if _, noted := c.h.Unreadable[name]; !got && !noted {
			c.h.Unreadable[name] = "no such line"
		}
	}
	c.h.Process = p
}

// caps names the bits of a /proc status capability mask; a bit past the
// table is named by number so it is never dropped.
func (c hostCollector) caps(name, hex string) *[]string {
	mask, err := strconv.ParseUint(hex, 16, 64)
	if err != nil {
		c.h.Unreadable[name] = "not a capability mask"
		return nil
	}
	out := capMaskNames(mask)
	return &out
}

// capMaskNames names the bits of a capability mask, [] for none.
func capMaskNames(mask uint64) []string {
	out := []string{}
	for mask != 0 {
		i := bits.TrailingZeros64(mask)
		mask &^= 1 << i
		out = append(out, capName(i))
	}
	return out
}

// capName names capability number i; past the table it is named by number,
// so a bit is never dropped.
func capName(i int) string {
	if i >= 0 && i < len(capNames) {
		return capNames[i]
	}
	return "CAP_" + strconv.Itoa(i)
}

func (c hostCollector) virtualization() *V02HostVirt {
	if c.h.Virtualization == nil {
		c.h.Virtualization = &V02HostVirt{Container: []string{}}
	}
	return c.h.Virtualization
}

func (c hostCollector) virt() {
	v := c.virtualization()
	v.DMIVendor = c.label("virtualization.dmiVendor", "/sys/class/dmi/id/sys_vendor")
	v.DMIProduct = c.label("virtualization.dmiProduct", "/sys/class/dmi/id/product_name")
	for _, f := range []string{"/.dockerenv", "/run/.containerenv"} {
		if e := c.exists("virtualization.container", f); e != nil && *e {
			v.Container = append(v.Container, f)
		}
	}
	// Absent is "not a systemd container"; any other read error is unknown, never absence.
	if b, err := c.src.readFile("/run/systemd/container"); err == nil {
		if w := strings.TrimSpace(string(b)); containerWordOK.MatchString(w) {
			v.Container = append(v.Container, "systemd:"+w)
		} else {
			v.Container = append(v.Container, "systemd")
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		c.h.Unreadable["virtualization.container"] = errnoText(err)
	}
	if _, ok := c.src.getenv("KUBERNETES_SERVICE_HOST"); ok {
		v.Container = append(v.Container, "kubernetes")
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

// cpuinfoField is the first value of key in /proc/cpuinfo.
func cpuinfoField(s, key string) string {
	for _, line := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok && strings.TrimSpace(k) == key {
			return strings.TrimSpace(v)
		}
	}
	return ""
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

// traceModeRequested is CILOCK_TRACE_MODE as the tracer reads it, "auto" when
// unset, and "invalid" for a value it refuses, so no free text is recorded.
func traceModeRequested() string {
	switch v := strings.ToLower(strings.TrimSpace(os.Getenv(EnvVarTraceMode))); v {
	case "":
		return "auto"
	case "auto", "ebpf", "ptrace":
		return v
	default:
		return "invalid"
	}
}
