// Package hosttracing decides whether a TEST may arm commandrun's host-global
// tracing: eBPF kprobes and fanotify FAN_OPEN_PERM marks on whole filesystems
// (/, /usr, /opt, /home, /tmp). Armed on a shared CI runner (uid 0 with
// SYS_ADMIN, BPF and PERFMON, in the host's initial user namespace) those hook
// every process on the box, and the nightly ring lost its runner to them
// (#11461, #11877).
//
// The answer fails toward "not isolated": a test that cannot prove it is on
// an isolated host skips rather than arms.
package hosttracing

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
)

// EnvDedicatedHost is set by an operator on a dedicated VM that may be hooked
// whole. Only the exact value EnvDedicatedHostValue counts.
const (
	EnvDedicatedHost      = "COMMANDRUN_TEST_TRACING_HOST"
	EnvDedicatedHostValue = "dedicated"
)

// uidMapPath is read to detect a user namespace; a variable for tests.
var uidMapPath = "/proc/self/uid_map"

// Isolated reports whether host-global tracing may be armed here, and why.
//
// It is isolated when the operator declares a dedicated host, or when the
// process runs in a user namespace other than the initial one (sysbox, rootless
// containers), where an fanotify filesystem mark or a kprobe cannot reach the
// host. Anything else, including an unreadable or unparseable uid_map, is not
// isolated.
func Isolated() (bool, string) {
	if os.Getenv(EnvDedicatedHost) == EnvDedicatedHostValue {
		return true, EnvDedicatedHost + "=" + EnvDedicatedHostValue
	}
	f, err := os.Open(uidMapPath)
	if err != nil {
		return false, fmt.Sprintf("cannot read %s (%v), so a user namespace is not proven", uidMapPath, err)
	}
	defer func() { _ = f.Close() }()
	initial, err := isInitialUIDMap(f)
	if err != nil {
		return false, fmt.Sprintf("cannot parse %s (%v), so a user namespace is not proven", uidMapPath, err)
	}
	if initial {
		return false, "the process is in the host's initial user namespace and " + EnvDedicatedHost + " is not " + EnvDedicatedHostValue
	}
	return true, "the process is in a non-initial user namespace"
}

// isInitialUIDMap reports whether a uid_map is the initial namespace's
// identity map: exactly one line, "0 0 4294967295".
func isInitialUIDMap(r io.Reader) (bool, error) {
	var lines [][]string
	s := bufio.NewScanner(r)
	for s.Scan() {
		if fields := strings.Fields(s.Text()); len(fields) > 0 {
			lines = append(lines, fields)
		}
	}
	if err := s.Err(); err != nil {
		return false, err
	}
	if len(lines) == 0 {
		return false, fmt.Errorf("empty uid_map")
	}
	for _, l := range lines {
		if len(l) != 3 {
			return false, fmt.Errorf("malformed uid_map line %q", strings.Join(l, " "))
		}
	}
	return len(lines) == 1 && lines[0][0] == "0" && lines[0][1] == "0" && lines[0][2] == "4294967295", nil
}

// SkipUnlessIsolated skips t unless host-global tracing may be armed here.
// Call it before anything that could arm eBPF or an fanotify mark.
func SkipUnlessIsolated(t testing.TB) {
	t.Helper()
	if ok, why := Isolated(); !ok {
		t.Skipf("host-global tracing is not armed on a shared host (#11877): %s", why)
	}
}
