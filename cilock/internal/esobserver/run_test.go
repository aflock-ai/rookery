// jade:ring local

//go:build unix

package esobserver

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

func init() { fakeObserver = runFakeObserver }

// fakeConnected is the line the box-form fake prints once it has connected.
const fakeConnected = "connected"

// runFakeObserver is the fake. argv is the observer's own argv: --report-fd
// 3 --handshake -- cmd... ; "running" the command means writing a marker file
// named by its first argument, so a test can tell whether anything ran.
func runFakeObserver(mode string, args []string) int {
	report := os.NewFile(3, "report")
	box := len(args) > 1 && args[0] == "--report-socket"
	if box { // the box form (serve_test.go)
		c, err := net.Dial("unix", args[1])
		if err != nil {
			return 125
		}
		if report, err = c.(*net.UnixConn).File(); err != nil {
			return 125
		}
		_ = c.Close()
		fmt.Println(fakeConnected) // start (serve_test.go) waits for this
	}
	cmd := args[len(args)-1]
	plain, _ := os.ReadFile(filepath.Join("testdata", "plain.json"))
	switch mode {
	case "unavailable":
		fmt.Fprintln(report, `{"v":1,"observer":"cilock-esobs","observer_version":"0.1.0","client":"descendants","status":"unavailable","reason":"es_new_descendants_client: not entitled","baseline":{"ruid":0,"euid":0,"rgid":0,"egid":0},"root_pid":0,"exit_status":-1,"events":{"total":0,"exec":0,"fork":0,"exit":0,"setid":0,"sudo":0,"su":0,"other":0},"min_message_version":0,"seq_tracked":false,"first_global_seq":0,"dropped":0,"gaps":0,"outlived":0,"live_overflow":false,"privilege_changes":0,"changes_omitted":0,"changes":[]}`)
		if box {
			// Stay until Serve closes the connection: on darwin a client
			// that exits before Serve accepts takes its queued connection,
			// and this line, with it (#15158).
			_, _ = io.Copy(io.Discard, report)
		}
		return 125
	case "silent":
		return 1
	case "forge": // an observed report with no handshake, from anything at all
		_, _ = report.Write(plain)
		return 0
	case "flood": // a first line longer than any report, then nothing
		_, _ = report.Write(bytes.Repeat([]byte("x"), maxReport+16))
		_, _ = io.ReadFull(report, make([]byte, 1))
		return 0
	case "hang": // never writes the ready line
		_, _ = io.ReadFull(report, make([]byte, 1))
		return 0
	}
	ready := `{"v":1,"ready":true}` + "\n"
	if mode == "chatty" {
		// Ready, then more bytes before the go byte, in one write: the extra
		// line is already there when the liveness check looks, instead of
		// racing its probe window.
		ready += ready
	}
	_, _ = io.WriteString(report, ready)
	if mode == "gone" { // ready, then away before any go byte
		if box {
			// Away only once the test says Serve holds the connection, by
			// closing stdin; see unavailable above for why (#15158).
			_, _ = io.Copy(io.Discard, os.Stdin)
		}
		return 1
	}
	if _, err := io.ReadFull(report, make([]byte, 1)); err != nil {
		return 125 // refused: run nothing
	}
	_ = os.WriteFile(cmd, []byte("ran"), 0o600)
	switch mode {
	case "garbage":
		fmt.Fprintln(report, "not a report")
	default:
		_, _ = report.Write(plain)
	}
	return 0
}

// useFake points Run at this test binary in fake mode, with verify standing
// in for the code-signature check (trust_darwin_test.go covers the real one).
func useFake(t *testing.T, mode string, verify func(int) error) string {
	t.Helper()
	t.Setenv(fakeObserverEnv, mode)
	saved, savedFile := verifyObserver, verifyObserverFile
	t.Cleanup(func() { verifyObserver, verifyObserverFile = saved, savedFile })
	verifyObserver = func(pid int) (Identity, error) {
		if err := verify(pid); err != nil {
			return Identity{}, err
		}
		return fakeID, nil
	}
	verifyObserverFile = func(string) error { return nil }
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return exe
}

// fakeCDHash is what the stand-in check reads from the fake observer.
const fakeCDHash = "0123456789abcdef0123456789abcdef01234567"

var fakeID = Identity{CDHash: fakeCDHash, Signing: nodeevidence.ObserverSigningDevelopment}

func runObs(t *testing.T, exe string) (Observation, bool) {
	t.Helper()
	marker := filepath.Join(t.TempDir(), "ran")
	obs, err := Run(exe, []string{marker}, nil, io.Discard, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	_, statErr := os.Stat(marker)
	return obs, statErr == nil
}

func run(t *testing.T, exe string) (Report, bool) {
	t.Helper()
	obs, ran := runObs(t, exe)
	if obs.Report.Status == StatusUnavailable && obs.CDHash != "" {
		t.Fatalf("a run that never passed the handshake carries cdhash %q", obs.CDHash)
	}
	return obs.Report, ran
}

// The cdhash is the one the pid check read, and only a checked run has one.
func TestRunObserved(t *testing.T) {
	var verified int
	obs, ran := runObs(t, useFake(t, "ok", func(pid int) error { verified = pid; return nil }))
	if !ran || verified == 0 {
		t.Fatalf("ran %t, verified pid %d: want the command run after a check of the observer's pid", ran, verified)
	}
	if f := obs.Report.Failures(); len(f) != 0 || obs.Identity != fakeID {
		t.Fatalf("failures %q, identity %+v: want none and the checked pid's identity", f, obs.Identity)
	}
}

// An observer that fails its signature check is killed before the go byte:
// nothing runs under it, and the answer is unavailable, never observed. The
// check itself watches for the command for a moment, so a Run that sent the
// byte first is caught even though the kill that follows could beat the fake.
func TestRunRefusesAnUnverifiedObserver(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	ranDuringCheck := false
	exe := useFake(t, "ok", func(int) error {
		for deadline := time.Now().Add(300 * time.Millisecond); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			if _, err := os.Stat(marker); err == nil {
				ranDuringCheck = true
				break
			}
		}
		return errors.New("not ours")
	})
	obs, err := Run(exe, []string{marker}, nil, io.Discard, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if _, statErr := os.Stat(marker); ranDuringCheck || statErr == nil {
		t.Fatal("the command ran under an observer that failed its check")
	}
	if rep := obs.Report; rep.Status != StatusUnavailable || !strings.Contains(rep.Reason, "not ours") || obs.CDHash != "" {
		t.Fatalf("report %+v cdhash %q, want unavailable naming the check, with no cdhash", rep, obs.CDHash)
	}
}

func TestRunNeverPassesWithoutAReport(t *testing.T) {
	ok := func(int) error { return nil }
	saved := readyTimeout
	t.Cleanup(func() { readyTimeout = saved })
	for mode, want := range map[string]string{
		"unavailable": StatusUnavailable, // no client: the observer's own report
		"silent":      StatusUnavailable, // no ready line at all
		"forge":       StatusUnavailable, // an observed report, but no handshake and no check
		"flood":       StatusUnavailable, // a first line past the size bound
		"hang":        StatusUnavailable, // no ready line before the deadline
		"garbage":     StatusFailed,      // a report that does not parse
	} {
		t.Run(mode, func(t *testing.T) {
			// Only hang needs the ready deadline to pass. Every other fake
			// answers or exits, so it keeps the full wait: a short one races
			// the fake's exec and turns garbage into "no ready line" (#15158).
			readyTimeout = saved
			if mode == "hang" {
				readyTimeout = 300 * time.Millisecond
			}
			rep, _ := run(t, useFake(t, mode, ok))
			if rep.Status != want || len(rep.Failures()) == 0 {
				t.Fatalf("report %+v, want %s and failing", rep, want)
			}
		})
	}
}

// A file that fails the check is never started: unverified code never holds
// the report socket, so it can neither answer nor hand the socket on.
func TestRunNeverStartsAnUnverifiedFile(t *testing.T) {
	started := false
	exe := useFake(t, "ok", func(int) error { started = true; return nil })
	verifyObserverFile = func(string) error { return errors.New("not ours") }
	rep, ran := run(t, exe)
	if ran || started || rep.Status != StatusUnavailable || !strings.Contains(rep.Reason, "not ours") {
		t.Fatalf("ran %t, handshake reached %t, report %+v: want nothing started and unavailable", ran, started, rep)
	}
}

// A caller's stdin that never returns cannot hold Run: os/exec copies it on
// a goroutine that killing the observer does not unblock, so both the
// refusal and the observed path must still come back.
func TestRunReturnsWhileStdinBlocks(t *testing.T) {
	for name, verify := range map[string]func(int) error{
		"refused":  func(int) error { return errors.New("not ours") },
		"observed": func(int) error { return nil },
	} {
		t.Run(name, func(t *testing.T) {
			exe := useFake(t, "ok", verify)
			stdin, w := io.Pipe()
			t.Cleanup(func() { _ = w.Close() })
			done := make(chan Report, 1)
			go func() {
				obs, _ := Run(exe, []string{filepath.Join(t.TempDir(), "ran")}, stdin, io.Discard, io.Discard)
				done <- obs.Report
			}()
			select {
			case rep := <-done:
				if name == "refused" && rep.Status != StatusUnavailable {
					t.Fatalf("report %+v, want unavailable", rep)
				}
			case <-time.After(waitDelay + 10*time.Second):
				t.Fatal("Run did not return while stdin blocked")
			}
		})
	}
}
