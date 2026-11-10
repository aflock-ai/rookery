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

package commandrun

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Read-report loss is invisible from inside the stream: when the logging
// system drops sandbox reports under load, `log stream` emits no record of it
// and the predicate filters any it might (measured, lane macfz 2026-11-08:
// one live process reading 5,000 / 20,000 / 60,000 files lost 24% / 50% / 51%
// of its reports with every counter at zero). So the session measures the
// channel from outside it: while the command runs, a sandboxed probe reads a
// session-private file every heartbeatInterval and appends one byte to a
// counter file AFTER each read. Every counted byte is a read that happened,
// so its report must arrive; a missing one is a loss on the same channel the
// build's reads travel, and it is declared (fileReadHeartbeatsLost and the
// file-reads-lost gap), never silent.
//
// The check is statistical: a loss rate r over n heartbeats goes unseen with
// probability (1-r)^n. At 100 heartbeats a second, a 3% loss over a one-second
// burst is missed with probability about 5%; a burst that loses half is not.

// The heartbeat measures the channel; it cannot see a loss confined to one
// busy process. Measured on mint-6: one process reading 20,000 files lost 5%
// of its reports while a concurrent heartbeat lost none, and a raw `log
// stream` capture of the same burst lacked 55% with no quarantine, loss or
// rate-limit record anywhere in the log. On a loaded worker (load 31) even
// 1,000 reads in about 0.3 s lost 1.2%. So a process whose read reports
// exceed readRateCeiling within one readRateWindowMillis window of report time is
// declared; the rate is about 1,000 a second, the fastest every measured
// lossy burst exceeded.
const (
	readRateCeiling      = 100
	readRateWindowMillis = 100
)

// noteReadRate counts one read report against its process's current window
// and flags each process-window that crosses the ceiling. Caller holds s.mu.
func (s *sandboxSession) noteReadRate(ev sandboxEvent) {
	at, ok := reportTime(ev.timestamp)
	if !ok {
		return
	}
	sec := at.UnixMilli() / readRateWindowMillis
	if s.readRate == nil {
		s.readRate = make(map[int]*readRateWindow)
	}
	w := s.readRate[ev.pid]
	if w == nil || w.sec != sec {
		w = &readRateWindow{sec: sec}
		s.readRate[ev.pid] = w
	}
	w.count += 1 + uint64(ev.duplicates)
	if w.count > readRateCeiling && !w.flagged {
		w.flagged = true
		s.readRateExceeded++
	}
}

type readRateWindow struct {
	sec     int64
	count   uint64
	flagged bool
}

// heartbeatStaleAfter is the longest stretch between beats (or from the last
// beat to the stop) the monitor accepts: 200 beat periods, well past the
// scheduling stalls of a loaded worker, far short of any build.
const heartbeatStaleAfter = 2 * time.Second

// heartbeatProbeScript is the probe: one long-lived perl process (exec
// replaces the shell, so the pid the session registered is the pid every
// heartbeat report carries, and the loop forks nothing; a `sleep` per beat
// would add exec reports). It reports each beat's wall time, and on SIGUSR1
// an "ack", on its stdout: a pipe only cilock holds, so a traced command
// running as the same user has no file to truncate or rewrite. Any I/O
// failure ends it with a distinct status rather than retrying silently.
func heartbeatProbeScript(canary, interval string) string {
	// The leading read holds the probe until startReadHeartbeat releases it,
	// after registering the heartbeat (see startHeldProbe).
	return "read _ 2>/dev/null; exec /usr/bin/perl -MTime::HiRes=time -e '" +
		`$| = 1; $SIG{USR1} = sub { print "ack\n" or exit 4; exit 0; }; ` +
		`while (1) { open(my $f, "<", $ARGV[0]) or exit 2; my $x = <$f>; close $f; printf "%.3f\n", time() or exit 3; ` +
		`select(undef, undef, undef, $ARGV[1]); }' ` +
		shellQuote(canary) + " " + interval
}

// heartbeatInterval is the probe's period. Short enough that a one-second
// burst carries about 100 heartbeats, cheap enough to be noise beside a build
// (one open and one short pipe write each).
const heartbeatInterval = "0.01"

type readHeartbeat struct {
	dir     string
	canary  string
	probe   heldProbe
	sent    uint64 // beats the probe reported, fixed when it stops
	stopped bool
	// exited is closed by the watcher the moment the probe exits, whoever
	// ended it.
	exited chan struct{}
	// The probe's own reports, read off its stdout pipe. Guarded by mu.
	mu         sync.Mutex
	beats      uint64
	lastBeat   time.Time
	longestGap time.Duration
	acked      bool
	readerDone chan struct{}
}

// watchHeartbeatProbe reaps the probe as soon as it exits.
func watchHeartbeatProbe(hb *readHeartbeat) {
	hb.exited = make(chan struct{})
	p := hb.probe.cmd
	if p == nil || p.Process == nil || p.ProcessState != nil {
		close(hb.exited) // never started, or already reaped: it has exited
		return
	}
	go func() {
		_ = p.Wait()
		close(hb.exited)
	}()
}

// readHeartbeatReports consumes the probe's stdout until it closes: each
// line is a beat's wall time, or the ack. The gap between consecutive beats
// is measured on the probe's own clock, so a slow reader cannot fake a stall.
func readHeartbeatReports(hb *readHeartbeat, out *os.File) {
	hb.readerDone = make(chan struct{})
	go func() {
		defer close(hb.readerDone)
		defer func() { _ = out.Close() }()
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			hb.mu.Lock()
			if line == "ack" {
				hb.acked = true
			} else if f, err := strconv.ParseFloat(line, 64); err == nil && f > 0 {
				at := time.Unix(0, int64(f*float64(time.Second)))
				if hb.beats > 0 {
					if d := at.Sub(hb.lastBeat); d > hb.longestGap {
						hb.longestGap = d
					}
				}
				hb.lastBeat = at
				hb.beats++
			}
			hb.mu.Unlock()
		}
	}()
}

// startReadHeartbeat launches the probe. It runs only when the read channel
// was proven (the read canary came back): heartbeats over an unproven channel
// would measure nothing that is not already declared unobserved.
func (s *sandboxSession) startReadHeartbeat() {
	if s.readCapture == nil || !s.readCapture.proven {
		return
	}
	// From here on the channel is proven, so a monitor that cannot start is a
	// declared failure: silence would read as "no loss measured".
	dir, err := os.MkdirTemp("", "cilock-heartbeat-*")
	if err != nil {
		s.failHeartbeat("cannot create its directory: " + err.Error())
		return
	}
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		s.failHeartbeat("cannot resolve its directory: " + err.Error())
		return
	}
	hb := &readHeartbeat{dir: dir, canary: filepath.Join(dir, "beat")}
	if err := os.WriteFile(hb.canary, []byte("b\n"), 0o600); err != nil {
		_ = os.RemoveAll(dir)
		s.failHeartbeat("cannot write its canary: " + err.Error())
		return
	}
	r, w, err := os.Pipe()
	if err != nil {
		_ = os.RemoveAll(dir)
		s.failHeartbeat("cannot open its report pipe: " + err.Error())
		return
	}
	profile := s.profileForRun() + `(allow file-read-data (literal ` + strconv.Quote(hb.canary) + `) (with report))`
	probe, ok := s.startHeldProbeTo(w, heartbeatProbeScript(hb.canary, heartbeatInterval), profile)
	_ = w.Close() // the probe holds its own copy; EOF on r is the probe's exit
	if !ok {
		_ = r.Close()
		_ = os.RemoveAll(dir)
		s.failHeartbeat("its probe did not start")
		return
	}
	hb.probe = probe
	watchHeartbeatProbe(hb)
	readHeartbeatReports(hb, r)
	// Register before release: noteHeartbeat counts a canary report only
	// once s.heartbeat names the probe, and the reader counts every beat, so
	// a beat reported earlier would read as a lost one.
	s.mu.Lock()
	s.heartbeat = hb
	s.mu.Unlock()
	probe.release()
	// The command starts only after the first beat: a monitor whose first
	// sample came late (or never) did not watch the start of the run.
	if reason := s.awaitFirstHeartbeat(hb, heartbeatStaleAfter); reason != "" {
		s.failHeartbeat(reason)
	}
}

// awaitFirstHeartbeat waits (bounded) for the probe's first reported beat
// and returns why it did not come, or "".
func (s *sandboxSession) awaitFirstHeartbeat(hb *readHeartbeat, limit time.Duration) string {
	deadline := time.Now().Add(limit)
	for {
		hb.mu.Lock()
		n := hb.beats
		hb.mu.Unlock()
		if n > 0 {
			return ""
		}
		if time.Now().After(deadline) {
			return "its probe did not beat within " + limit.String() + " of starting"
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// failHeartbeat records why the loss monitor did not measure the whole run.
// The first reason is kept.
func (s *sandboxSession) failHeartbeat(reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.heartbeatFailure == "" {
		s.heartbeatFailure = reason
	}
}

// heartbeatMonitorFailure is why the read-loss monitor did not measure the
// whole run, or "" when it did (or was never owed: an unproven channel).
func (s *sandboxSession) heartbeatMonitorFailure() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.heartbeatFailure
}

// stopReadHeartbeat stops the probe and settles how many heartbeats it sent.
// Called when the command exits and before the drain, so the drain's own
// barrier delivers the last heartbeats' reports.
func (s *sandboxSession) stopReadHeartbeat() {
	s.mu.Lock()
	hb := s.heartbeat
	s.mu.Unlock()
	if hb == nil || hb.stopped {
		return
	}
	// The probe must still be alive and beating when the command ends. Its
	// process state cannot prove that, so the stop asks: SIGUSR1 makes a live
	// probe report "ack" and exit. No ack means it was gone before the ask.
	stopAt := time.Now()
	if p := hb.probe.cmd; p != nil && p.Process != nil {
		if hb.exited == nil {
			watchHeartbeatProbe(hb)
		}
		if err := p.Process.Signal(syscall.SIGUSR1); err != nil {
			s.failHeartbeat("its probe was gone when the command ended: " + err.Error())
		}
		select {
		case <-hb.exited:
		case <-time.After(heartbeatStaleAfter):
			_ = p.Process.Kill()
			<-hb.exited
			s.failHeartbeat("its probe did not answer the stop")
		}
	}
	if hb.readerDone != nil {
		select {
		case <-hb.readerDone:
		case <-time.After(heartbeatStaleAfter):
			s.failHeartbeat("its report pipe did not close")
		}
	}
	hb.mu.Lock()
	n, acked, last, longest := hb.beats, hb.acked, hb.lastBeat, hb.longestGap
	hb.mu.Unlock()
	switch {
	case !acked:
		s.failHeartbeat("its probe ended before the command did (no answer to the stop)")
	case n == 0:
		s.failHeartbeat("no heartbeat sampled the run")
	default:
		if d := stopAt.Sub(last); d > longest {
			longest = d
		}
		if longest > heartbeatStaleAfter {
			// A stall that recovered still left this stretch unmeasured.
			s.failHeartbeat("its probe went " + longest.Round(time.Millisecond).String() + " without a beat during the run")
		}
	}
	s.mu.Lock()
	hb.sent, hb.stopped = n, true
	s.mu.Unlock()
	_ = os.RemoveAll(hb.dir)
}

// noteHeartbeat counts one delivered heartbeat. Caller holds s.mu.
func (s *sandboxSession) noteHeartbeat(ev sandboxEvent) bool {
	if s.heartbeat == nil || ev.op != opFileRead || ev.detail != s.heartbeat.canary || ev.pid != s.heartbeat.probe.pid {
		return false
	}
	// The kernel folds identical rapid reports into one ("N duplicate reports
	// for ..."); every heartbeat's report is identical, so the folded ones
	// arrived too and count.
	s.heartbeatSeen += 1 + uint64(ev.duplicates)
	return true
}

// heartbeatTally returns heartbeats sent and the ones whose reports never
// arrived. Sent counts reads the probe completed and reported, so a report
// delivered for a read killed before its line can make seen exceed sent by
// one; that is not a loss.
func (s *sandboxSession) heartbeatTally() (sent, lost uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.heartbeat == nil || !s.heartbeat.stopped {
		return 0, 0
	}
	sent = s.heartbeat.sent
	if sent > s.heartbeatSeen {
		lost = sent - s.heartbeatSeen
	}
	return sent, lost
}

func shellQuote(v string) string { return "'" + strings.ReplaceAll(v, "'", `'"'"'`) + "'" }

// readRateExceededCount is the process-windows over the read-rate ceiling.
func (s *sandboxSession) readRateExceededCount() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readRateExceeded
}
