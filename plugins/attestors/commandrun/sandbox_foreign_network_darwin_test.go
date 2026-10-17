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
	"io"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The report stream is machine-wide. Another sandboxed process on the same
// Mac, here a second "build" running its own report profile the way a
// concurrent cilock run on a shared mint worker does, narrates its own
// connects and accepts. When such a process exits before its kernel facts can
// be polled, ancestry cannot place it, and booking its reports on THIS build's
// root as egress nobody could describe is the #12212 failure (seven
// AF_UNOBSERVED connect/accept records on a script that made one loopback
// connect). The run's own reports carry a per-run tag, so a report without it
// is proven to come from outside this run's sandbox, because macOS forbids a
// sandboxed process from applying a second profile.
func TestForeignSandboxedEgressIsNotThisBuilds(t *testing.T) {
	// The churn below is a stranger to every other commandrun run on this
	// Mac; take the host first (host_churn_lock_darwin_test.go).
	holdHostForChurn(t)
	port := listenLoopback(t)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	foreignRuns := 0
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// The strangers: short-lived, sandboxed with the untagged report
			// rule, connecting over and over so some of their reports land
			// after the process is gone and its facts cannot be read.
			for {
				select {
				case <-stop:
					return
				default:
				}
				foreignCanaryPair(port)
				mu.Lock()
				foreignRuns++
				mu.Unlock()
			}
		}()
	}

	// The build itself touches no network at all.
	script := writeScript(t, "#!/bin/sh\n/bin/sleep 3\n")
	// Under this much foreign churn the tracer may refuse to attest because
	// a stranger's ancestry could not be decided before it vanished: either
	// at the snapshot ("could not rule out as the command's"), or in the
	// drain, where a report from a pid whose facts were already gone keeps
	// the quiet clock running ("were still arriving"). Both refusals fail
	// closed and are not what this test is about, so they are retried; any
	// other error, or any foreign record in an attested run, still fails.
	// The drain refusal failed 2 of 5 full-package runs on a darwin worker
	// before it was retried here (#12318).
	var rc *CommandRun
	var err error
	for attempt := 1; attempt <= 5; attempt++ {
		rc, err = traceScript(t, []string{"/bin/sh", script})
		if err == nil || !undecidableStrangerRefusal(err) {
			break
		}
		t.Logf("attempt %d refused (fail-closed, undecidable stranger): %v", attempt, err)
	}
	close(stop)
	wg.Wait()
	if err != nil {
		t.Fatalf("Attest: %v", err)
	}
	if foreignRuns < 5 {
		t.Fatalf("the foreign connector ran only %d times; the test proved nothing", foreignRuns)
	}
	if conns := darwinConnections(rc); len(conns) != 0 {
		t.Errorf("a build that made no connection recorded %d after %d foreign sandboxed connects ran beside it: %+v",
			len(conns), foreignRuns, conns)
	}
	d := rc.Summary.Diagnostics.Darwin
	if d == nil {
		t.Fatal("summary carries no darwin diagnostics")
	}
	t.Logf("foreign runs=%d unattributed=%d unproven=%d", foreignRuns, d.NetworkReportsUnattributed, d.NetworkReportsUnprovenOwnership)
	if d.NetworkReportsUnattributed+d.NetworkReportsUnprovenOwnership == 0 {
		t.Fatal("the stream delivered none of the strangers' reports; the test proved nothing")
	}
	if d.NetworkReportsUnprovenOwnership != 0 {
		t.Errorf("NetworkReportsUnprovenOwnership = %d: foreign untagged reports were treated as possibly this build's",
			d.NetworkReportsUnprovenOwnership)
	}
}

// undecidableStrangerRefusal reports whether err is one of the tracer's
// fail-closed refusals to attest because a stranger could not be decided.
func undecidableStrangerRefusal(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "could not rule out as the command's") ||
		strings.Contains(msg, "reports attributable to this build were still arriving")
}

// foreignCanaryPair is what another cilock run's network canary does on the
// same Mac: a sandboxed listener and a sandboxed connector, the listener
// killed as soon as the connect returns. The listener's accept report reaches
// the stream after it is gone, so its kernel facts can no longer be read.
func foreignCanaryPair(port int) {
	profile := `(version 1)(allow default)` + networkReportRule
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	lport := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	listener := exec.Command(sandboxExecPath, "-p", profile, //nolint:gosec // fixed test binary and profile
		"/usr/bin/nc", "-l", "-k", "127.0.0.1", strconv.Itoa(lport))
	if listener.Start() != nil {
		return
	}
	defer func() { _ = listener.Process.Kill(); _ = listener.Wait() }()
	for i := 0; i < 50; i++ {
		if c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(lport)); err == nil {
			_ = c.Close()
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	connector := exec.Command(sandboxExecPath, "-p", profile, //nolint:gosec // fixed test binary and profile
		"/usr/bin/nc", "-z", "-w", "1", "127.0.0.1", strconv.Itoa(lport))
	_ = connector.Run()
	_ = port
}

// Attribution: an unproven pid's network report WITHOUT this run's tag is a
// stranger's (dropped and counted as proven foreign); WITH it, the report came
// from inside this run's sandbox and keeps failing toward non-hermetic.
func TestUntaggedUnprovenNetworkIsProvenForeign(t *testing.T) {
	t.Parallel()
	const rootPid = 100
	mk := func(ownTag bool) darwinTreeInput {
		return darwinTreeInput{
			rootPid: rootPid,
			events: []sandboxEvent{
				{pid: rootPid, op: opExecStar, detail: "/bin/sh"},
				{pid: 999, op: opNetworkOutbound, detail: "remote:*:443", ownTag: ownTag},
				{pid: 998, op: opNetworkInbound, detail: "local:*:5000", ownTag: ownTag},
			},
			members:          map[int]bool{rootPid: true},
			canaries:         map[int]bool{},
			facts:            map[int]procFacts{rootPid: {ppid: 1, pgid: rootPid, ok: true}, 999: {}, 998: {}},
			ownNetworkTagged: true,
		}
	}

	diag := &DarwinTraceDiagnostics{}
	root := findProcess(buildDarwinTree(mk(false), diag), rootPid)
	if root != nil && root.Network != nil && len(root.Network.Connections) != 0 {
		t.Errorf("untagged reports from unproven pids were booked on the root: %+v", root.Network.Connections)
	}
	if diag.NetworkReportsUnattributed != 2 || diag.NetworkReportsUnprovenOwnership != 0 {
		t.Errorf("untagged: unattributed=%d unproven=%d, want 2 and 0", diag.NetworkReportsUnattributed, diag.NetworkReportsUnprovenOwnership)
	}

	diag = &DarwinTraceDiagnostics{}
	procs := buildDarwinTree(mk(true), diag)
	root = findProcess(procs, rootPid)
	if root == nil || root.Network == nil || len(root.Network.Connections) != 2 {
		t.Fatalf("tagged reports from unproven pids must still fail toward non-hermetic; root=%+v diag=%+v", root, *diag)
	}
	for _, c := range root.Network.Connections {
		if c.Family != FamilyNotObservable || c.Address != HostNotObservable {
			t.Errorf("tagged: the root carries an endpoint it never proved it made: %+v", c)
		}
	}
	if diag.NetworkReportsUnprovenOwnership != 2 {
		t.Errorf("tagged: unproven=%d, want 2", diag.NetworkReportsUnprovenOwnership)
	}
	// And each tagged report keeps its endpoint on the pid the kernel named
	// (#13402): the tag proves it was inside this run's sandbox.
	for pid, call := range map[int]string{999: "connect", 998: "accept"} {
		p := findProcess(procs, pid)
		if p == nil || p.ParentPID != 0 || p.Network == nil || len(p.Network.Connections) != 1 || p.Network.Connections[0].Syscall != call {
			t.Errorf("tagged: pid %d did not keep its %s endpoint with an unknown parent: %+v", pid, call, p)
		}
	}

	// A session that did not tag (no network rule applied) keeps the old rule.
	in := mk(false)
	in.ownNetworkTagged = false
	diag = &DarwinTraceDiagnostics{}
	root = findProcess(buildDarwinTree(in, diag), rootPid)
	if root == nil || root.Network == nil || len(root.Network.Connections) != 2 {
		t.Errorf("without a session tag, unproven reports must keep failing toward non-hermetic; diag=%+v", *diag)
	}
}

// The kernel appends a rule's message after the report on its own line.
func TestSplitReportTag(t *testing.T) {
	t.Parallel()
	cases := []struct {
		msg, body, tag string
		tagged         bool
	}{
		{"Sandbox: nc(1) allow network-outbound remote:*:443\n" + reportTagPrefix + "abc", "Sandbox: nc(1) allow network-outbound remote:*:443", "abc", true},
		{"Sandbox: nc(1) allow network-outbound remote:*:443", "Sandbox: nc(1) allow network-outbound remote:*:443", "", false},
		// Something else after the newline is not a tag; leave the line alone.
		{"Sandbox: sh(1) allow process-exec* /tmp/a\nb", "Sandbox: sh(1) allow process-exec* /tmp/a\nb", "", false},
		// A tag line must be the LAST line and a single line.
		{"Sandbox: x(1) allow network-outbound\n" + reportTagPrefix + "a\nb", "Sandbox: x(1) allow network-outbound\n" + reportTagPrefix + "a\nb", "", false},
		// The tag rides the network rule only. On any other report a
		// trailing "\ncilock-run:..." is part of the path the kernel named
		// and must survive: stripping it would sign an exec or read of a
		// different, shorter path.
		{"Sandbox: sh(1) allow process-exec* /tmp/a\n" + reportTagPrefix + "abc", "Sandbox: sh(1) allow process-exec* /tmp/a\n" + reportTagPrefix + "abc", "", false},
		{"Sandbox: sh(1) allow process-exec /tmp/a\n" + reportTagPrefix + "abc", "Sandbox: sh(1) allow process-exec /tmp/a\n" + reportTagPrefix + "abc", "", false},
		{"Sandbox: sh(1) allow process-exec-interpreter /tmp/a\n" + reportTagPrefix + "abc", "Sandbox: sh(1) allow process-exec-interpreter /tmp/a\n" + reportTagPrefix + "abc", "", false},
		{"Sandbox: cat(1) allow file-read-data /tmp/a\n" + reportTagPrefix + "abc", "Sandbox: cat(1) allow file-read-data /tmp/a\n" + reportTagPrefix + "abc", "", false},
		{"Sandbox: sh(1) allow process-fork\n" + reportTagPrefix + "abc", "Sandbox: sh(1) allow process-fork\n" + reportTagPrefix + "abc", "", false},
		{"1 duplicate report for Sandbox: sh(1) allow process-exec* /tmp/a\n" + reportTagPrefix + "abc", "1 duplicate report for Sandbox: sh(1) allow process-exec* /tmp/a\n" + reportTagPrefix + "abc", "", false},
		{"hello\n" + reportTagPrefix + "abc", "hello\n" + reportTagPrefix + "abc", "", false},
		// Every network op, duplicate-coalesced and denied ones included, is tagged.
		{"Sandbox: nc(1) allow network-inbound local:*:443\n" + reportTagPrefix + "abc", "Sandbox: nc(1) allow network-inbound local:*:443", "abc", true},
		{"Sandbox: nc(1) allow network-bind local:*:443\n" + reportTagPrefix + "abc", "Sandbox: nc(1) allow network-bind local:*:443", "abc", true},
		{"2 duplicate reports for Sandbox: nc(1) deny(1) network-outbound remote:*:443\n" + reportTagPrefix + "abc", "2 duplicate reports for Sandbox: nc(1) deny(1) network-outbound remote:*:443", "abc", true},
	}
	for _, c := range cases {
		body, tag, tagged := splitReportTag(c.msg)
		if body != c.body || tag != c.tag || tagged != c.tagged {
			t.Errorf("splitReportTag(%q) = %q, %q, %v; want %q, %q, %v", c.msg, body, tag, tagged, c.body, c.tag, c.tagged)
		}
		if tagged {
			if ev, ok := parseSandboxReport(body); !ok || !strings.HasSuffix(ev.detail, ":443") {
				t.Errorf("the untagged body did not parse: %+v ok=%v", ev, ok)
			}
		}
	}
}

// Every profile this run applies tags its network reports with the run's tag.
func TestRunProfileTagsNetworkReports(t *testing.T) {
	t.Parallel()
	s := &sandboxSession{reportTag: "t0"}
	if got, want := s.profileForRun(), taggedNetworkRule("t0"); !strings.Contains(got, want) {
		t.Errorf("profile %q lacks the tagged network rule %q", got, want)
	}
	if strings.Contains(s.profileForRun(), networkReportRule) {
		t.Error("the untagged network rule is still in the run's profile")
	}
	// Tagging rewrites the rule's text, so whether the run reports network
	// must be read from the base profile, or a tagged run would read as
	// "no network rule" and drop its own egress.
	if !s.profileReportsNetwork() {
		t.Error("a tagged run with the network rule reads as not reporting network")
	}
	stripped := &sandboxSession{reportTag: "t0", profile: strings.ReplaceAll(sandboxProfile, networkReportRule, "")}
	if stripped.profileReportsNetwork() {
		t.Error("a run without the network rule reads as reporting network")
	}
}

// Through the reader: the tag is stripped from network reports only. An exec
// whose path ends in a tag-shaped line keeps its full path (and so takes the
// unparseable path, like any path with a newline) rather than being signed as
// an exec of the shorter path in front of it.
func TestReaderStripsTagFromNetworkReportsOnly(t *testing.T) {
	t.Parallel()
	const own = "0123456789abcdef0123456789abcdef"
	kernel := func(msg string) string {
		return `{"processImagePath":"/kernel",` +
			`"senderImagePath":"/System/Library/Extensions/Sandbox.kext/Contents/MacOS/Sandbox",` +
			`"processID":0,"userID":0,"timestamp":"2026-10-10 11:04:02.113000-0400",` +
			`"eventMessage":` + strconv.Quote(msg) + `}`
	}
	feed := strings.Join([]string{
		kernel("Sandbox: sh(2000000001) allow process-exec* /tmp/a\n" + reportTagPrefix + own),
		kernel("Sandbox: nc(2000000002) allow network-outbound remote:*:443\n" + reportTagPrefix + own),
		kernel("Sandbox: nc(2000000003) allow network-outbound remote:*:80\n" + reportTagPrefix + "someoneelse"),
		"",
	}, "\n")
	s := &sandboxSession{
		reportTag:  own,
		stdout:     io.NopCloser(strings.NewReader(feed)),
		readerDone: make(chan struct{}),
		facts:      map[int]procFacts{},
		pinned:     map[imageIdentity]pinnedImage{},
		canaryPIDs: map[int]procFacts{},
	}
	s.stopping.Store(true) // reading a fixed buffer to EOF is not an early end
	s.read()
	<-s.readerDone
	for _, img := range s.pinned {
		_ = img.file.Close()
	}

	byPid := map[int]sandboxEvent{}
	for _, ev := range s.events {
		byPid[ev.pid] = ev
	}
	if len(byPid) != 3 {
		t.Fatalf("events = %+v, want one per report", s.events)
	}
	if ev := byPid[2000000001]; ev.op != opUnparseable {
		t.Errorf("exec with a tag-shaped path suffix = %+v; want %s, not an exec of a truncated path", ev, opUnparseable)
	}
	if ev := byPid[2000000002]; ev.op != opNetworkOutbound || ev.detail != "remote:*:443" || !ev.ownTag {
		t.Errorf("own tagged network report = %+v; want outbound remote:*:443 with ownTag", ev)
	}
	if ev := byPid[2000000003]; ev.op != opNetworkOutbound || ev.detail != "remote:*:80" || ev.ownTag {
		t.Errorf("foreign tagged network report = %+v; want outbound remote:*:80 without ownTag", ev)
	}
}
