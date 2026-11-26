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

package commandrun

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// In a container cilock runs in a nested pid namespace: the kernel's event
// pids are global, /proc names the namespace's, so userspace cannot read a
// silent parent's ancestry. A process that only forks through fork(2) never
// emits (clone and clone3 are traced, fork and vfork are not: musl's fork,
// glibc's vfork), and every event of its descendants used to wait for it and
// be rejected at the end of the stream. The kernel
// knew they descend from the build (it marked them at fork), so the trace
// must admit them all.
const (
	// nestedPidnsOutEnv names the file the re-executed test, running inside
	// the new pid namespace, writes its result to.
	nestedPidnsOutEnv = "COMMANDRUN_TEST_NESTED_PIDNS_OUT"
	// nestedPidnsNEnv overrides the number of descendants.
	nestedPidnsNEnv = "COMMANDRUN_TEST_NESTED_PIDNS_N"
	// nestedPidnsHostEnv=1 runs the workload in the host pid namespace, to
	// compare against the /proc adoption path there.
	nestedPidnsHostEnv = "COMMANDRUN_TEST_NESTED_PIDNS_HOST"
	// nestedPidnsDefaultN children each open ld.so, libc and the file, so
	// their events outnumber the 65,536 userspace could hold.
	nestedPidnsDefaultN = 20000
	nestedPidnsParallel = 64
	// nestedPidnsTraceBound is the inner trace's bound: above its 8.5-minute
	// worst case on the matrix, under the kernel matrix pass's 15-minute
	// TestTimeout (jade/internal/kernelmatrix/selection.go), so a trace that
	// is really stuck still fails with its stacks before the pass is killed.
	nestedPidnsTraceBound = 12 * time.Minute
)

type nestedPidnsProc struct {
	PID, PPID   int
	Program     string
	Cmdline     string
	OpenedProbe bool
	// Opened is what a cat that did not record the probe recorded instead,
	// so a failure names where its open went (a wrong cwd, say).
	Opened   []string `json:",omitempty"`
	Unhashed []string `json:",omitempty"`
}

type nestedPidnsResult struct {
	Skip        string
	Probe       string
	N           int
	RootPID     int
	AttestErr   string
	WallNs      int64
	MaxRSSKiB   int64
	TracerPID   int
	Diagnostics json.RawMessage
	Gaps        []TraceGap
	Procs       []nestedPidnsProc
}

func TestNestedPidNamespaceAdmission(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test: tens of thousands of traced processes")
	}
	if out := os.Getenv(nestedPidnsOutEnv); out != "" {
		nestedPidnsInner(t, out)
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root: unshare of a pid namespace and the eBPF tracer")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)
	host := os.Getenv(nestedPidnsHostEnv) == "1"
	unshare, err := exec.LookPath("unshare")
	if err != nil && !host {
		t.Skipf("unshare not available: %v", err)
	}
	self, err := os.Executable()
	require.NoError(t, err)

	out := filepath.Join(t.TempDir(), "result.json")
	args := []string{"-test.run=^TestNestedPidNamespaceAdmission$", "-test.v", "-test.count=1"}
	var cmd *exec.Cmd
	if host {
		cmd = exec.Command(self, args...)
	} else {
		// -f: the test becomes pid 1 of the new namespace, as cilock is
		// in a container; --mount-proc so /proc names that namespace.
		cmd = exec.Command(unshare, append([]string{"-pf", "--mount-proc", self}, args...)...)
	}
	cmd.Env = append(os.Environ(), nestedPidnsOutEnv+"="+out)
	combined, err := cmd.CombinedOutput()
	t.Logf("inner run (host pidns=%v):\n%s", host, combined)
	require.NoError(t, err, "inner run failed")

	b, err := os.ReadFile(out)
	require.NoError(t, err, "inner run wrote no result")
	var res nestedPidnsResult
	require.NoError(t, json.Unmarshal(b, &res))
	if res.Skip != "" {
		t.Skip(res.Skip)
	}
	var d TraceDiagnostics
	require.NoError(t, json.Unmarshal(res.Diagnostics, &d))
	t.Logf("N=%d wall=%s maxRSS=%dKiB procs=%d attestErr=%q", res.N, time.Duration(res.WallNs), res.MaxRSSKiB, len(res.Procs), res.AttestErr)
	t.Logf("diagnostics: %s", res.Diagnostics)

	// Lost ring or probe events are a different bug; they would make the
	// count below fail for a reason this test does not name.
	assert.Zero(t, d.RingbufOpenatDrops, "ring buffer dropped openat events")
	// The programs with no preemption-proof twin in use (preemptCountedOnly:
	// the fork and path-identity programs, and the exec tracepoint before
	// 6.7) can skip runs on a kernel that preempts tracing programs (#16473: tp_btf/sched_process_exec skipped 26
	// of ~20,000 execs on ubuntu2604's preempt=lazy before its kprobe twin,
	// #16703). The trace must then declare exactly that many as a
	// probe-events-missed gap. A skipped exec costs a process its exec record,
	// not its opens, and the exact counts below still catch an open lost or
	// resolved wrongly. A miss by any other program is a different bug.
	var missed, counted uint64
	for k, n := range d.ProbeEventsMissedBy {
		if preemptCountedOnly(k) {
			counted += n
		} else {
			missed += n
		}
	}
	assert.Zero(t, missed, "probes missed events: %v", d.ProbeEventsMissedBy)
	if counted > 0 {
		declared := false
		for _, g := range res.Gaps {
			declared = declared || (g.Kind == GapProbeEventsMissed && g.Count == d.ProbeEventsMissed)
		}
		assert.True(t, declared, "%d skipped runs %v and no %s gap of that count: %+v",
			d.ProbeEventsMissed, d.ProbeEventsMissedBy, GapProbeEventsMissed, res.Gaps)
	}
	assert.Zero(t, d.EventsRejectedByUserspace, "events the kernel admitted were rejected by userspace")
	assert.Zero(t, d.ExecsRejectedByUserspace, "execs the kernel admitted were rejected by userspace")
	// RED-STRIP-BEGIN fields the fix adds
	// Every process in the workload was forked by a lineage parent, so every
	// event it made carries the lineage bit and none is admitted unproven.
	assert.Zero(t, d.EventsAdmittedUnproven, "events admitted without proven descent; the kernel marked every task at fork")
	assert.Zero(t, d.ProcessesGroupOnly, "processes admitted without proven descent; the kernel marked every one at fork")
	if assert.NotNil(t, d.Capture, "no capture diagnostics") && assert.NotNil(t, d.Capture.Admission, "no admission capture") {
		assert.Equal(t, "lineage", d.Capture.Admission.Mode)
		assert.Zero(t, d.Capture.Admission.LineageFail, "task storage refused a lineage mark")
		assert.GreaterOrEqual(t, d.Capture.Admission.ForksMarked, uint64(res.N), "forks the kernel marked with lineage")
	}
	// RED-STRIP-END

	// Each child opens the probe file once, by a path relative to the silent
	// child's cwd, and OpenedFiles keys by the absolute path, so exactly N
	// processes carry it: a cwd read from the wrong /proc entry (a global pid
	// looked up in a namespace's /proc) would resolve the open elsewhere.
	// Exact, not a ratio: with no ring or probe loss asserted above, any
	// shortfall is an event the trace dropped.
	byPID := map[int]nestedPidnsProc{}
	var openers []nestedPidnsProc
	for _, p := range res.Procs {
		byPID[p.PID] = p
		if p.OpenedProbe {
			openers = append(openers, p)
		}
	}
	assert.Len(t, openers, res.N, "processes that recorded the probe file")

	// The workload is the root, its silent child and the N cats. Anything
	// else in the record is a process outside the build that the kernel's
	// pid-number heuristics matched, and its reads would be signed as the
	// build's materials.
	parents := map[int]bool{}
	for _, p := range openers {
		parents[p.PPID] = true
	}
	var foreign []nestedPidnsProc
	for _, p := range res.Procs {
		if !p.OpenedProbe && p.PID != res.RootPID && !parents[p.PID] {
			foreign = append(foreign, p)
		}
	}
	assert.Empty(t, foreign, "processes outside the traced tree are in the record")

	// The silent child makes no event, so the record cannot hold it and no
	// opener's ParentPID chain reaches the root through the record. What the
	// record does carry: every opener names the same parent, and that parent
	// is neither the root nor the tracer. Fork edge records (EVT_FORK) will
	// put the silent child in the record; then this becomes "every chain
	// reaches the root".
	root, rootRecorded := byPID[res.RootPID]
	require.True(t, rootRecorded, "the traced root (pid %d) is not in the record", res.RootPID)
	tracer := root.PPID
	shared := map[int]int{}
	for _, p := range openers {
		shared[p.PPID]++
	}
	assert.Len(t, shared, 1, "openers' ParentPIDs (pid: count); all were forked by the one silent child")
	for ppid := range shared {
		assert.NotZero(t, ppid, "openers recorded with no ParentPID")
		assert.NotEqual(t, res.RootPID, ppid, "openers' parent is the root, so the silent child was skipped")
		assert.NotEqual(t, tracer, ppid, "openers' parent is the tracer")
		assert.NotEqual(t, res.TracerPID, ppid, "openers' parent is the tracer")
	}
}

// nestedPidnsInner runs inside the new pid namespace (or the host's, for the
// comparison): it traces the workload and writes what the outer run asserts.
func nestedPidnsInner(t *testing.T, out string) {
	res := nestedPidnsResult{N: nestedPidnsDefaultN}
	write := func() {
		if t.Skipped() && res.Skip == "" {
			res.Skip = "skipped inside the pid namespace (see the inner run's output)"
		}
		b, err := json.Marshal(res)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(out, b, 0o600))
	}
	defer write()
	if v := os.Getenv(nestedPidnsNEnv); v != "" {
		n, err := strconv.Atoi(v)
		require.NoError(t, err)
		res.N = n
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	// fanotify marks whole filesystems on a shared box; admission is the
	// eBPF path's alone.
	t.Setenv(EnvVarFanotify, "0")
	skipIfNoEBPFCaps(t)
	res.TracerPID = os.Getpid()

	res.Probe = filepath.Join(t.TempDir(), "probe.txt")
	require.NoError(t, os.WriteFile(res.Probe, []byte("x\n"), 0o644))
	if runtime.GOARCH != "amd64" {
		res.Skip = "the silent forker calls fork(2), which only amd64 has"
		return
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		res.Skip = "python3 not available: " + err.Error()
		return
	}
	helper := filepath.Join(t.TempDir(), "silent_forker.py")
	require.NoError(t, os.WriteFile(helper, []byte(nestedPidnsSilentForker), 0o644))
	argv := []string{python, helper, strconv.Itoa(res.N), strconv.Itoa(nestedPidnsParallel), res.Probe}

	// This trace is the matrix's longest: 20,000 traced processes took 5 to
	// 8.5 minutes on 4 vCPU guests (#17172, #18266). The shared 5-minute
	// bound (#22800) is for a stuck BPF link, not a long workload, and failed
	// this run at exactly 300s on ubuntu2604 every night since it landed.
	// This inner process traces nothing else, so raising the bound here
	// moves no other test's.
	ebpfTraceBound = nestedPidnsTraceBound
	start := time.Now()
	rc := runUnderEBPFRun(t, argv)
	res.WallNs = time.Since(start).Nanoseconds()
	var ru syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &ru) == nil {
		res.MaxRSSKiB = ru.Maxrss
	}
	require.NotNil(t, rc.Summary, "trace produced no summary")
	d, err := json.Marshal(rc.Summary.Diagnostics)
	require.NoError(t, err)
	res.Diagnostics = d
	if rc.Summary.Coverage != nil {
		res.Gaps = rc.Summary.Coverage.Gaps
	}
	for _, p := range rc.Processes {
		_, opened := p.OpenedFiles[res.Probe]
		proc := nestedPidnsProc{PID: p.ProcessID, PPID: p.ParentPID, Program: p.Program, Cmdline: p.Cmdline, OpenedProbe: opened}
		if !opened && strings.Contains(p.Cmdline, "probe.txt") {
			for path := range p.OpenedFiles {
				proc.Opened = append(proc.Opened, path)
			}
			for _, u := range p.UnhashedOpens {
				proc.Unhashed = append(proc.Unhashed, u.Path+": "+u.Reason)
			}
		}
		res.Procs = append(res.Procs, proc)
		if res.RootPID == 0 && strings.Contains(p.Cmdline, helper) {
			res.RootPID = p.ProcessID
		}
	}
}

// nestedPidnsSilentForker is the traced command. The python process is the
// traced root and emits its own exec and opens; its os.fork child (glibc
// clone, traced) never execs and only calls fork(2), wait4 and exit, so the
// tracer sees nothing from it. Its children exec /bin/cat on the probe file,
// at most par at a time. Everything is imported and looked up before the fork
// so the child opens nothing.
const nestedPidnsSilentForker = `import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
raw = libc.syscall
SYS_fork = 57
n, par, f = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
os.chdir(os.path.dirname(f))
argv = ["/bin/cat", "./" + os.path.basename(f)]
pid = os.fork()
if pid:
    _, status = os.waitpid(pid, 0)
    sys.exit(os.waitstatus_to_exitcode(status))
running = 0
for _ in range(n):
    if running >= par:
        os.wait()
        running -= 1
    child = raw(SYS_fork)
    if child == 0:
        os.execv(argv[0], argv)
    if child < 0:
        os._exit(1)
    running += 1
while running:
    os.wait()
    running -= 1
os._exit(0)
`

// The inner trace's bound must cover the workload and still fire before the
// kernel matrix pass's 15-minute TestTimeout.
func TestNestedPidnsTraceBoundFitsTheWorkloadAndThePass(t *testing.T) {
	const worstObserved = 8*time.Minute + 30*time.Second
	const passTimeout = 15 * time.Minute
	if nestedPidnsTraceBound <= worstObserved {
		t.Errorf("nestedPidnsTraceBound %v does not cover the %v this trace took on 4 vCPU", nestedPidnsTraceBound, worstObserved)
	}
	if nestedPidnsTraceBound >= passTimeout {
		t.Errorf("nestedPidnsTraceBound %v is not under the pass's %v TestTimeout, so a stuck trace would die without its stacks", nestedPidnsTraceBound, passTimeout)
	}
	if nestedPidnsTraceBound <= ebpfTraceBound {
		t.Errorf("nestedPidnsTraceBound %v is not above the shared %v bound that failed this trace at 300s", nestedPidnsTraceBound, ebpfTraceBound)
	}
}
