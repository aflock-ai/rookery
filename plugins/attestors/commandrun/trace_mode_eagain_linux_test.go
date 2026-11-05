//go:build linux

package commandrun

import (
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// BPF_PROG_LOAD fails with EAGAIN when a signal is pending while the verifier
// runs (kernel c3494801cd17, "bpf: check pending signals while verifying
// programs"), and a Go process takes signals all the time (SIGURG preempts
// goroutines). libbpf retries for that reason (86edaed37963). The probe did
// not, so a root process with every capability read the EAGAIN as "eBPF
// unavailable" and traced the whole build with ptrace (#17132).
func TestProbeRetriesATransientEAGAIN(t *testing.T) {
	calls := 0
	fd, errno := retryEAGAIN(probeLoadAttempts, func() (uintptr, syscall.Errno) {
		calls++
		if calls < 3 {
			return 0, unix.EAGAIN
		}
		return 7, 0
	})
	if errno != 0 || fd != 7 || calls != 3 {
		t.Fatalf("fd=%d errno=%v after %d calls; want fd 7, no error, after 3", fd, errno, calls)
	}
}

// A persistent EAGAIN stops after the bounded attempts and is reported, so a
// probe can never spin.
func TestProbeGivesUpOnAPersistentEAGAIN(t *testing.T) {
	calls := 0
	_, errno := retryEAGAIN(probeLoadAttempts, func() (uintptr, syscall.Errno) {
		calls++
		return 0, unix.EAGAIN
	})
	if errno != unix.EAGAIN || calls != probeLoadAttempts {
		t.Fatalf("errno=%v after %d calls; want EAGAIN after %d", errno, calls, probeLoadAttempts)
	}
}

// Any other error is final at once: EPERM is a real answer, not a race.
func TestProbeDoesNotRetryOtherErrors(t *testing.T) {
	calls := 0
	_, errno := retryEAGAIN(probeLoadAttempts, func() (uintptr, syscall.Errno) {
		calls++
		return 0, unix.EPERM
	})
	if errno != unix.EPERM || calls != 1 {
		t.Fatalf("errno=%v after %d calls; want EPERM after 1", errno, calls)
	}
}
