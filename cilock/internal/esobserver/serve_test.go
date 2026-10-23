// jade:ring local

//go:build darwin || linux

package esobserver

import (
	"bufio"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/testhome"
)

// listen is the node's report socket that Serve accepts on.
func listen(t *testing.T) *net.UnixListener {
	t.Helper()
	path := testhome.SocketPath(t, "report.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

// start runs this test binary as the fake observer in the box form: it
// connects back to ln, as launchd would start it from the plist. It returns
// the started "job", the marker the command writes when it runs, and
// release, which lets a "gone" fake exit (it holds until its stdin closes).
//
// It returns only once the fake has connected, which the fake says on its
// stdout, so acceptTimeout bounds only what a case means it to: a job that
// never connects. No fake exits before Serve holds its connection either
// (run_test.go): on darwin a queued connection whose client has exited is
// dropped from the accept queue, so a fake that exited first turned its case
// into "never connected" (#15158).
func start(t *testing.T, ln *net.UnixListener, mode string) (job *exec.Cmd, marker string, release func()) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	marker = filepath.Join(t.TempDir(), "ran")
	connected, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = connected.Close() }()
	hold, held, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	release = func() { _ = held.Close() }
	cmd := exec.Command(exe, "--report-socket", ln.Addr().String(), "--", marker)
	cmd.Env = append(os.Environ(), fakeObserverEnv+"="+mode)
	cmd.Stdin, cmd.Stdout = hold, w
	err = cmd.Start()
	_, _ = hold.Close(), w.Close() // the fake holds these ends now
	if err != nil {
		release()
		t.Fatal(err)
	}
	t.Cleanup(func() { release(); _ = cmd.Process.Kill(); _ = cmd.Wait() })
	if err := connected.SetReadDeadline(time.Now().Add(connectWait)); err != nil {
		t.Fatal(err)
	}
	if line, err := bufio.NewReader(connected).ReadString('\n'); line != fakeConnected+"\n" {
		t.Fatalf("the fake observer never connected to %s: read %q, %v", ln.Addr(), line, err)
	}
	return cmd, marker, release
}

// connectWait bounds how long start waits for the fake to exec and connect.
// It guards against a hung fake; no case measures it.
const connectWait = 2 * time.Minute

func box(t *testing.T, mode string) (*net.UnixListener, *exec.Cmd, string, func()) {
	t.Helper()
	ln := listen(t)
	cmd, marker, release := start(t, ln, mode)
	return ln, cmd, marker, release
}

// fakeVerify stands in for the code-signature check, as useFake does.
func fakeVerify(t *testing.T, verify func(int) error) {
	t.Helper()
	saved, savedAccept, savedProbe := verifyObserver, acceptTimeout, livenessProbe
	t.Cleanup(func() { verifyObserver, acceptTimeout, livenessProbe = saved, savedAccept, savedProbe })
	acceptTimeout, livenessProbe = 3*time.Second, 100*time.Millisecond
	verifyObserver = func(pid int) (Identity, error) {
		if err := verify(pid); err != nil {
			return Identity{}, err
		}
		return fakeID, nil
	}
}

func ran(marker string) bool { _, err := os.Stat(marker); return err == nil }

func TestServeObservesTheBoxJob(t *testing.T) {
	var checked int
	fakeVerify(t, func(pid int) error { checked = pid; return nil })
	ln, job, marker, _ := box(t, "ok")
	obs, err := Serve(ln, job.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	if f := obs.Report.Failures(); len(f) != 0 || obs.Identity != fakeID || checked != job.Process.Pid || !ran(marker) {
		t.Fatalf("failures %q cdhash %q checked pid %d (job %d) ran %t", f, obs.CDHash, checked, job.Process.Pid, ran(marker))
	}
}

// A process that is not the box job is refused even when it connects first,
// and Serve goes on to accept the job. The impostor connects before the job
// exists, so it is first in the accept queue and Serve must deal with it.
func TestServeRefusesAnotherProcessFirst(t *testing.T) {
	fakeVerify(t, func(int) error { return nil })
	ln := listen(t)
	impostor, err := net.Dial("unix", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = impostor.Close() }()
	if _, err := impostor.Write([]byte("{\"v\":1,\"ready\":true}\n")); err != nil {
		t.Fatal(err)
	}
	job, marker, _ := start(t, ln, "ok")
	obs, err := Serve(ln, job.Process.Pid)
	if err != nil || obs.Report.Status != StatusObserved || !ran(marker) {
		t.Fatalf("report %+v err %v ran %t: want the job observed", obs.Report, err, ran(marker))
	}
	// Serve must have closed the impostor: no go byte, and EOF or a reset
	// rather than a timeout, which would mean it was never accepted at all.
	_ = impostor.SetReadDeadline(time.Now().Add(time.Second))
	n, err := impostor.Read(make([]byte, 1))
	var ne net.Error
	if n != 0 || err == nil || (errors.As(err, &ne) && ne.Timeout()) {
		t.Fatalf("impostor read %d bytes, err %v: want its connection closed by Serve, no go byte", n, err)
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
			ln, job, marker, release := box(t, tc.mode)
			if tc.mode == "gone" {
				// Serve holds the connection and has read the ready line
				// by the time it checks the signature, so only then is the
				// fake let go, and the check waits for it to exit: the
				// liveness check, not a race, decides this case.
				fakeVerify(t, func(pid int) error { release(); _ = job.Wait(); return verify(pid) })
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
