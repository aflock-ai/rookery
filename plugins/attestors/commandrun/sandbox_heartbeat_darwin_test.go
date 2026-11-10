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

//go:build darwin

// jade:ring local

package commandrun

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A heartbeat whose report never arrived is a declared loss; a report for a
// read killed before its counter byte is not.
func TestHeartbeatTallyDeclaresMissingReports(t *testing.T) {
	s := &sandboxSession{canaryPIDs: map[int]procFacts{}}
	s.heartbeat = &readHeartbeat{canary: "/hb/beat", probe: heldProbe{pid: 42}, sent: 10, stopped: true}
	for i := 0; i < 7; i++ {
		require.True(t, s.noteHeartbeat(sandboxEvent{pid: 42, op: opFileRead, detail: "/hb/beat"}))
	}
	require.False(t, s.noteHeartbeat(sandboxEvent{pid: 43, op: opFileRead, detail: "/hb/beat"}), "another pid is not a heartbeat")
	require.False(t, s.noteHeartbeat(sandboxEvent{pid: 42, op: opFileRead, detail: "/elsewhere"}))
	sent, lost := s.heartbeatTally()
	require.Equal(t, uint64(10), sent)
	require.Equal(t, uint64(3), lost)

	// Coalesced repeats ("N duplicate reports for ...") are delivered heartbeats.
	s.heartbeatSeen = 0
	require.True(t, s.noteHeartbeat(sandboxEvent{pid: 42, op: opFileRead, detail: "/hb/beat", duplicates: 9}))
	_, lost = s.heartbeatTally()
	require.Zero(t, lost, "nine folded duplicates plus the report itself are ten delivered heartbeats")

	s.heartbeatSeen = 11
	_, lost = s.heartbeatTally()
	require.Zero(t, lost, "one extra report (read before the kill, byte never written) is not a loss")
}

// The tally is not trusted until the probe has stopped and its count is read.
func TestHeartbeatTallyBeforeStopIsEmpty(t *testing.T) {
	s := &sandboxSession{heartbeat: &readHeartbeat{sent: 5}}
	sent, lost := s.heartbeatTally()
	require.Zero(t, sent)
	require.Zero(t, lost)
}

// A declared heartbeat loss surfaces as the file-reads-lost coverage gap.
func TestHeartbeatLossBecomesCoverageGap(t *testing.T) {
	cov := deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendDarwinSandbox,
		Diagnostics: TraceDiagnostics{Darwin: &DarwinTraceDiagnostics{FileReadsObserved: true, FileReadHeartbeats: 100, FileReadHeartbeatsLost: 4}}})
	found := false
	for _, g := range cov.Gaps {
		if g.Kind == GapFileReadsLost {
			found = true
			require.Equal(t, uint64(4), g.Count)
		}
	}
	require.True(t, found, "a lost heartbeat must be declared in the coverage, never silent")
}

// A process past the read-rate ceiling within one window of report time is
// declared once per process-window; a slower process and a later window are
// not.
func TestReadRateCeilingDeclaresBurstingProcess(t *testing.T) {
	s := &sandboxSession{}
	ts := "2026-11-08 06:00:01.000001-0800"
	for i := 0; i < readRateCeiling+5; i++ {
		s.noteReadRate(sandboxEvent{pid: 7, op: opFileRead, timestamp: ts})
	}
	for i := 0; i < readRateCeiling; i++ {
		s.noteReadRate(sandboxEvent{pid: 8, op: opFileRead, timestamp: ts})
	}
	require.Equal(t, uint64(1), s.readRateExceededCount(), "only the bursting process-second is declared, once")
	// Coalesced repeats count toward the rate.
	s.noteReadRate(sandboxEvent{pid: 9, op: opFileRead, timestamp: ts, duplicates: readRateCeiling})
	require.Equal(t, uint64(2), s.readRateExceededCount())
	// A new window starts a new count.
	s.noteReadRate(sandboxEvent{pid: 7, op: opFileRead, timestamp: "2026-11-08 06:00:01.200001-0800"})
	require.Equal(t, uint64(2), s.readRateExceededCount())
}

// A loss monitor that could not run is declared, never read as "no loss".
func TestHeartbeatMonitorFailureIsDeclared(t *testing.T) {
	t.Run("setup", func(t *testing.T) {
		t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "absent"))
		s := &sandboxSession{readCapture: &darwinReadCapture{proven: true}}
		s.startReadHeartbeat()
		require.Nil(t, s.heartbeat)
		require.NotEmpty(t, s.heartbeatMonitorFailure(), "a heartbeat that never started must say so")
	})
	t.Run("unproven channel is not a monitor failure", func(t *testing.T) {
		s := &sandboxSession{readCapture: &darwinReadCapture{proven: false}}
		s.startReadHeartbeat()
		require.Empty(t, s.heartbeatMonitorFailure(), "an unproven channel is already declared unobserved")
	})
	t.Run("gap", func(t *testing.T) {
		cov := deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendDarwinSandbox,
			Diagnostics: TraceDiagnostics{Darwin: &DarwinTraceDiagnostics{FileReadsObserved: true, FileReadHeartbeatMonitor: "setup failed"}}})
		found := false
		for _, g := range cov.Gaps {
			found = found || g.Kind == GapFileReadsLost
		}
		require.True(t, found, "an unavailable loss monitor must be a declared gap")
	})
}

// testProbe starts cmd with its stdout on the report pipe, as the session
// does, and returns the heartbeat watching it.
func testProbe(t *testing.T, canary string, cmd *exec.Cmd) *readHeartbeat {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	cmd.Stdout = w
	require.NoError(t, cmd.Start())
	require.NoError(t, w.Close())
	hb := &readHeartbeat{dir: t.TempDir(), canary: canary, probe: heldProbe{pid: cmd.Process.Pid, cmd: cmd}}
	watchHeartbeatProbe(hb)
	readHeartbeatReports(hb, r)
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	return hb
}

// realProbe runs the session's probe program against a readable canary and
// waits for its first beat.
func realProbe(t *testing.T) *readHeartbeat {
	t.Helper()
	canary := filepath.Join(t.TempDir(), "beat")
	require.NoError(t, os.WriteFile(canary, []byte("b\n"), 0o600))
	hb := testProbe(t, canary, exec.Command("/bin/sh", "-c", heartbeatProbeScript(canary, "0.01")))
	require.Empty(t, (&sandboxSession{}).awaitFirstHeartbeat(hb, 5*time.Second))
	return hb
}

func stopped(hb *readHeartbeat) *sandboxSession {
	s := &sandboxSession{heartbeat: hb}
	s.stopReadHeartbeat()
	return s
}

// The probe must be alive, beating and able to answer at the stop; however
// it failed to be, the run is declared unmeasured.
func TestHeartbeatProbeLifecycle(t *testing.T) {
	t.Run("healthy", func(t *testing.T) {
		s := stopped(realProbe(t))
		require.Empty(t, s.heartbeatMonitorFailure(), "a live, beating probe that answers the stop is the normal end")
		sent, _ := s.heartbeatTally()
		require.Positive(t, sent)
	})
	t.Run("exited on its own", func(t *testing.T) {
		hb := testProbe(t, "", exec.Command("/usr/bin/false"))
		<-hb.exited
		require.NotEmpty(t, stopped(hb).heartbeatMonitorFailure())
	})
	t.Run("signaled by someone else, already reaped", func(t *testing.T) {
		hb := testProbe(t, "", exec.Command("/bin/sleep", "100"))
		require.NoError(t, hb.probe.cmd.Process.Signal(syscall.SIGTERM))
		<-hb.exited
		require.NotEmpty(t, stopped(hb).heartbeatMonitorFailure())
	})
	t.Run("SIGKILL from elsewhere just before the stop", func(t *testing.T) {
		// No sleep between the kill and the stop: a dead probe cannot answer.
		hb := realProbe(t)
		require.NoError(t, hb.probe.cmd.Process.Signal(syscall.SIGKILL))
		require.NotEmpty(t, stopped(hb).heartbeatMonitorFailure())
	})
	t.Run("stalled mid-run, resumed before the stop", func(t *testing.T) {
		hb := realProbe(t)
		require.NoError(t, hb.probe.cmd.Process.Signal(syscall.SIGSTOP))
		time.Sleep(heartbeatStaleAfter + 500*time.Millisecond)
		require.NoError(t, hb.probe.cmd.Process.Signal(syscall.SIGCONT))
		time.Sleep(100 * time.Millisecond) // fresh beats again: only the gap shows the stall
		require.NotEmpty(t, stopped(hb).heartbeatMonitorFailure(), "a stall the probe recovered from still left the run unmeasured")
	})
	t.Run("canary removed during the run", func(t *testing.T) {
		hb := realProbe(t)
		require.NoError(t, os.Remove(hb.canary))
		select {
		case <-hb.exited:
		case <-time.After(5 * time.Second):
			t.Fatal("the probe kept running after its canary was removed")
		}
		require.NotEmpty(t, stopped(hb).heartbeatMonitorFailure())
	})
	t.Run("never sampled", func(t *testing.T) {
		canary := filepath.Join(t.TempDir(), "absent")
		hb := testProbe(t, canary, exec.Command("/bin/sh", "-c", heartbeatProbeScript(canary, "0.01")))
		require.NotEmpty(t, (&sandboxSession{}).awaitFirstHeartbeat(hb, 200*time.Millisecond))
		require.NotEmpty(t, stopped(hb).heartbeatMonitorFailure())
	})
	t.Run("files a traced command can write do not move the tally", func(t *testing.T) {
		// The reports ride a pipe only cilock holds: anything written into
		// the heartbeat directory is ignored.
		hb := realProbe(t)
		for _, name := range []string{"count", "ack", "beat.bak"} {
			require.NoError(t, os.WriteFile(filepath.Join(hb.dir, name), []byte("9999999999.000\nack\n"), 0o600))
		}
		s := stopped(hb)
		require.Empty(t, s.heartbeatMonitorFailure())
		hb.mu.Lock()
		beats := hb.beats
		hb.mu.Unlock()
		sent, _ := s.heartbeatTally()
		require.Equal(t, beats, sent, "the tally is the probe's own reports")
	})
}

// The probe beats only once released: the session registers the heartbeat
// between start and release, so no beat can be parsed before noteHeartbeat
// knows its canary and pid. A beat parsed earlier was counted in sent but
// never in heartbeatSeen, and a lossless run declared file-reads-lost.
func TestHeartbeatProbeWaitsForRelease(t *testing.T) {
	canary := filepath.Join(t.TempDir(), "beat")
	require.NoError(t, os.WriteFile(canary, []byte("b\n"), 0o600))
	hold, release, err := os.Pipe()
	require.NoError(t, err)
	defer func() { _ = release.Close() }()
	cmd := exec.Command("/bin/sh", "-c", heartbeatProbeScript(canary, "0.01"))
	cmd.Stdin = hold
	hb := testProbe(t, canary, cmd)
	require.NoError(t, hold.Close())
	require.NotEmpty(t, (&sandboxSession{}).awaitFirstHeartbeat(hb, 300*time.Millisecond), "the probe beat before it was released")
	require.NoError(t, release.Close())
	require.Empty(t, (&sandboxSession{}).awaitFirstHeartbeat(hb, 5*time.Second), "the released probe never beat")
}

// A line the parser's queue drops is an unreadable record the moment it is
// dropped, not only once the collector reaches EOF.
func TestLineQueueOverflowCountsImmediately(t *testing.T) {
	s := &sandboxSession{}
	q := s.newReadQueue(2)
	for i := 0; i < 5; i++ {
		q.push([]byte("{}"))
	}
	s.mu.Lock()
	n := s.unparsed
	s.mu.Unlock()
	require.Equal(t, uint64(3), n, "three lines past the cap, counted before close")
}
