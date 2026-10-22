// jade:ring local

//go:build darwin || linux

package esobserver

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// box starts this test binary as the fake observer in the box form: it
// connects back to a socket Serve listens on, as launchd would start it from
// the plist. It returns the listener, the started "job", and the marker the
// command writes when it runs.
func box(t *testing.T, mode string) (*net.UnixListener, *exec.Cmd, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "report.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, "ran")
	cmd := exec.Command(exe, "--report-socket", path, "--", marker)
	cmd.Env = append(os.Environ(), fakeObserverEnv+"="+mode)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return ln, cmd, marker
}

// fakeVerify stands in for the code-signature check, as useFake does.
func fakeVerify(t *testing.T, verify func(int) error) {
	t.Helper()
	saved, savedAccept, savedProbe := verifyObserver, acceptTimeout, livenessProbe
	t.Cleanup(func() { verifyObserver, acceptTimeout, livenessProbe = saved, savedAccept, savedProbe })
	acceptTimeout, livenessProbe = 3*time.Second, 100*time.Millisecond
	verifyObserver = func(pid int) (string, error) {
		if err := verify(pid); err != nil {
			return "", err
		}
		return fakeCDHash, nil
	}
}

func ran(marker string) bool { _, err := os.Stat(marker); return err == nil }

func TestServeObservesTheBoxJob(t *testing.T) {
	var checked int
	fakeVerify(t, func(pid int) error { checked = pid; return nil })
	ln, job, marker := box(t, "ok")
	obs, err := Serve(ln, job.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	if f := obs.Report.Failures(); len(f) != 0 || obs.CDHash != fakeCDHash || checked != job.Process.Pid || !ran(marker) {
		t.Fatalf("failures %q cdhash %q checked pid %d (job %d) ran %t", f, obs.CDHash, checked, job.Process.Pid, ran(marker))
	}
}

// A process that is not the box job is refused even when it connects first,
// and Serve goes on to accept the job.
func TestServeRefusesAnotherProcessFirst(t *testing.T) {
	fakeVerify(t, func(int) error { return nil })
	ln, job, marker := box(t, "ok")
	// This test process races the job to the socket. Its connection is not
	// the job's, so it must never be handed the go byte.
	impostor, err := net.Dial("unix", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = impostor.Close() }()
	if _, err := impostor.Write([]byte("{\"v\":1,\"ready\":true}\n")); err != nil {
		t.Fatal(err)
	}
	obs, err := Serve(ln, job.Process.Pid)
	if err != nil || obs.Report.Status != StatusObserved || !ran(marker) {
		t.Fatalf("report %+v err %v ran %t: want the job observed", obs.Report, err, ran(marker))
	}
	_ = impostor.SetReadDeadline(time.Now().Add(time.Second))
	if b := make([]byte, 1); func() bool { n, _ := impostor.Read(b); return n == 1 }() {
		t.Fatal("the impostor was sent the go byte")
	}
}

func TestServeNeverPassesWithoutTheJob(t *testing.T) {
	for name, tc := range map[string]struct {
		mode   string
		pid    func(job int) int
		verify func(int) error
		reason string
	}{
		"the job is another pid":           {"ok", func(j int) int { return j + 100000 }, nil, "never connected"},
		"the observer fails its signature": {"ok", nil, func(int) error { return errors.New("not ours") }, "not ours"},
		"the observer is gone before go":   {"gone", nil, nil, "went away"},
		"the observer speaks before go":    {"chatty", nil, nil, "wrote again"},
		"the observer has no client":       {"unavailable", nil, nil, "without the handshake"},
	} {
		t.Run(name, func(t *testing.T) {
			verify := tc.verify
			if verify == nil {
				verify = func(int) error { return nil }
			}
			ln, job, marker := box(t, tc.mode)
			if tc.mode == "gone" {
				// The check runs only after the fake has exited, so the
				// liveness check, not a race, decides this case.
				fakeVerify(t, func(pid int) error { _ = job.Wait(); return verify(pid) })
			} else {
				fakeVerify(t, verify)
			}
			pid := job.Process.Pid
			if tc.pid != nil {
				pid = tc.pid(pid)
			}
			obs, err := Serve(ln, pid)
			if err != nil {
				t.Fatal(err)
			}
			if obs.Report.Status != StatusUnavailable || !strings.Contains(obs.Report.Reason, tc.reason) || obs.CDHash != "" || ran(marker) {
				t.Fatalf("report %+v cdhash %q ran %t: want unavailable naming %q, nothing run", obs.Report, obs.CDHash, ran(marker), tc.reason)
			}
		})
	}
}

func TestServeRefusesNoJob(t *testing.T) {
	if _, err := Serve(&net.UnixListener{}, 0); err == nil {
		t.Fatal("Serve accepted a zero job pid")
	}
}
