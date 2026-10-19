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
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// A forked child that never execs and never touches the network produces no
// report: the collector cannot see it, but the kernel process table can, for
// as long as it hangs off a tree member or shares the root's group. The sweep
// runs before the reap and lists exactly those.
func TestSweepFindsDescendantsThatNeverReported(t *testing.T) {
	t.Parallel()
	const rootPid, rootPgid = 100, 100
	root := procFacts{ppid: 50, pgid: rootPgid, startSec: 1000, ok: true}
	facts := map[int]procFacts{
		rootPid: root,
		200:     {ppid: rootPid, pgid: rootPgid, startSec: 1001, ok: true}, // reported member
	}
	table := []kinfoFacts{
		{pid: rootPid, facts: root},
		{pid: 200, facts: facts[200]},
		{pid: 300, facts: procFacts{ppid: 200, pgid: 300, startSec: 1002, ok: true}},      // fork-only child of a member, own group
		{pid: 400, facts: procFacts{ppid: 900, pgid: rootPgid, startSec: 1003, ok: true}}, // in the root's group
		{pid: 500, facts: procFacts{ppid: 1, pgid: 500, startSec: 1004, ok: true}},        // launchd child: undecidable, stated residual
		{pid: 600, facts: procFacts{ppid: 200, pgid: 600, startSec: 900, ok: true}},       // predates the root: not ours
		{pid: os.Getpid(), facts: procFacts{ppid: 1, pgid: 1, startSec: 1005, ok: true}},  // cilock itself
		{pid: 700, facts: procFacts{ppid: 1, pgid: 700, startSec: 1006, ok: true}},        // parent reaped, kept the root's session
		{pid: 800, facts: procFacts{ppid: launchdPid, pgid: 800, startSec: 1007, ok: true}, uid: 501, noTTY: true, comm: "perl"},
		{pid: 900, facts: procFacts{ppid: launchdPid, pgid: 900, startSec: 1008, ok: true}, uid: 501, noTTY: false, comm: "perl"}, // a terminal perl the user ran
	}
	const rootSid = 7
	// Fill in what the process table also carries: everyone here is this
	// user; the root and the members have a terminal; the launchd children
	// do not. 500 is a user-launched app (comm "Slack"); 800 is the
	// double-fork — same image as the member that forked it (perl), setsid'd,
	// parent gone.
	for i := range table {
		table[i].uid = 501
		table[i].noTTY = table[i].facts.ppid == launchdPid
		table[i].comm = "perl"
	}
	table[4].comm = "Slack"           // pid 500
	table[len(table)-1].noTTY = false // pid 900: a terminal perl the user ran
	sids := map[int]int{rootPid: rootSid, 200: rootSid, 300: rootSid, 400: rootSid, 500: 500, 600: rootSid, 700: rootSid, 800: 800, 900: 900}
	commOf := map[int]string{rootPid: "sh", 200: "perl", 500: "Slack"}
	got := sweepUnobservedDescendants(rootPid, rootPgid, rootSid, 501, root, facts, commOf, table, func(pid int) (int, error) { return sids[pid], nil })
	if len(got) != 4 || !got[300].ok || !got[400].ok || !got[700].ok || !got[800].ok {
		t.Fatalf("sweep = %v, want exactly pids 300, 400, 700 (same session, parent gone) and 800 (the double-fork)", got)
	}
}

// #13298: the double-fork rule admits an orphan by the comm a tree member
// reported under. The member that forked it (and the intermediate child)
// usually exits within milliseconds, so the collector's one facts read can
// find it gone (ok=false), and the exit-time table no longer lists it. Such a
// reporter is not provably foreign, so its comm must still count, or the
// orphan is never swept and the run signs. Every unreadable outcome of the
// facts read (pollProcFacts answers ok=false whatever else it got), for the
// forker, the intermediate, or both, must sweep the orphan; a READABLE
// reporter whose chain is proven elsewhere must still not lend its comm.
func TestSweepCountsTheCommOfAReporterWhoseFactsCouldNotBeRead(t *testing.T) {
	t.Parallel()
	const rootPid, rootPgid, rootSid, uid = 100, 100, 7, 501
	const forker, middle, orphan = 200, 300, 800
	root := procFacts{ppid: 50, pgid: rootPgid, startSec: 1000, ok: true}
	unread := map[string]func(map[int]procFacts, int){
		"gone":              func(f map[int]procFacts, pid int) { f[pid] = procFacts{} },
		"partial, ok=false": func(f map[int]procFacts, pid int) { f[pid] = procFacts{ppid: rootPid, pgid: rootPgid, startSec: 1001} },
		"zombie-reparented": func(f map[int]procFacts, pid int) { f[pid] = procFacts{ppid: launchdPid, startSec: 1001} },
	}
	table := []kinfoFacts{
		{pid: rootPid, facts: root, uid: uid, comm: "sh"},
		{pid: orphan, facts: procFacts{ppid: launchdPid, pgid: orphan, startSec: 1007, ok: true}, uid: uid, noTTY: true, comm: "perl"},
	}
	sids := map[int]int{rootPid: rootSid, orphan: orphan}
	sid := func(pid int) (int, error) { return sids[pid], nil }
	for _, gone := range [][]int{{forker}, {middle}, {forker, middle}} {
		for how, mark := range unread {
			facts := map[int]procFacts{rootPid: root}
			commOf := map[int]string{rootPid: "sh"}
			for _, pid := range gone {
				mark(facts, pid)
				commOf[pid] = "perl"
			}
			got := sweepUnobservedDescendants(rootPid, rootPgid, rootSid, uid, root, facts, commOf, table, sid)
			if !got[orphan].ok {
				t.Errorf("reporters %v %s: sweep = %v, want the double-forked orphan %d swept", gone, how, got, orphan)
			}
		}
	}

	// A readable reporter whose parent chain is proven elsewhere (a stranger
	// that predates nothing of ours) keeps not lending its comm.
	facts := map[int]procFacts{rootPid: root, 900: {ppid: 40, pgid: 900, startSec: 900, ok: true}}
	commOf := map[int]string{rootPid: "sh", 900: "perl"}
	if got := sweepUnobservedDescendants(rootPid, rootPgid, rootSid, uid, root, facts, commOf, table, sid); got[orphan].ok {
		t.Fatalf("a proven stranger's comm admitted orphan %d: %v", orphan, got)
	}
}

// An invocation whose argv[0] is an alias the sandbox wrapper cannot keep is
// refused before any session starts; the ordinary shapes pass.
func TestAliasedArgv0IsRefused(t *testing.T) {
	t.Parallel()
	c := exec.Command("/bin/echo", "hi")
	if err := argv0Preserved(c); err != nil {
		t.Fatalf("plain invocation refused: %v", err)
	}
	c.Args[0] = "echo"
	if err := argv0Preserved(c); err != nil {
		t.Fatalf("basename argv[0] refused: %v", err)
	}
	c.Args[0] = "busybox-applet"
	if err := argv0Preserved(c); err == nil || !strings.Contains(err.Error(), "argv[0]") {
		t.Fatalf("an aliased argv[0] was not refused: %v", err)
	}
	c.Args[0] = "busybox-applet"
	enableTracing(c)
	if c.Err == nil {
		t.Fatal("enableTracing did not carry the refusal onto the command")
	}
}

// End to end: a member forks a child that never execs, moves it to its own
// process group (escaping the reap) and both outlive the shell. Nothing about
// the child ever reached the report channel; the sweep sees it hanging off
// the live member, and the trace refuses rather than sign around it.
func TestForkOnlyDescendantStillRunningRefusesTheTrace(t *testing.T) {
	ours, err := traceEscapedOrphan(t, "my $p=fork(); if ($p==0) { POSIX::setpgid(0,0); mark($m, $$); sleep 4; exit 0 } sleep 4", true)
	if err == nil {
		t.Fatal("a fork-only descendant that outlived the command was signed away")
	}
	assertRefusalIsOurs(t, err, ours)
}

// The double-fork: a member forks a child that setsids and forks again, then
// every ancestor exits; the grandchild hangs off launchd in a fresh session
// and produced no report. It still runs the tree's image, has no terminal
// and is this user (the sweep's last signal), and the trace refuses.
func TestDoubleForkedSetsidOrphanRefusesTheTrace(t *testing.T) {
	ours, err := traceEscapedOrphan(t, "if (fork()==0) { POSIX::setsid(); mark(\"$m.child\", $$); "+
		"if (fork()==0) { mark($m, $$); sleep 4; exit 0 } exit 0 } exit 0", false)
	if err == nil {
		t.Fatal("a double-forked, setsid'd orphan that outlived the command was signed away")
	}
	assertRefusalIsOurs(t, err, ours)
}

// traceEscapedOrphan traces ONE run of a shell that starts perl running body
// and does not exit until the escaped process has said it is up, and returns
// the pids the test's own processes recorded with the trace's outcome.
//
// The handshake is what makes the run about the orphan. The old scripts
// slept half a second and hoped: on a loaded worker the forked child had not
// yet reached setsid/setpgid when the root exited, the group reap killed it,
// no orphan ever existed, and the trace signed a run in which nothing
// escaped. That is the right answer, and the test called it "signed away"
// (#13279). body calls mark(path, pid) once the process has escaped; $m is
// the marker the shell waits for.
//
// ONE attempt, never traceScript's retry. A refusal resting on undecided
// processes is exactly what an orphan off launchd produces, so retrying it
// threw away the correct outcome and re-rolled the race until one run lost it.
func traceEscapedOrphan(t *testing.T, body string, background bool) ([]int, error) {
	t.Helper()
	if _, err := exec.LookPath("perl"); err != nil {
		t.Skip("perl not available")
	}
	m := filepath.Join(t.TempDir(), "orphan")
	amp := ""
	if background {
		amp = " &"
	}
	// The escaped process drops the root's stdio: holding the tracer's stdout
	// pipe would keep exec.Cmd.Wait blocked until it exits. The rename makes
	// the marker appear whole, so the shell never reads half a pid.
	script := writeScript(t, "#!/bin/sh\n"+
		"m='"+m+"'\n"+
		"/usr/bin/perl -e 'use POSIX; sub mark { my ($f, $p) = @_; open(F, \">\", \"$f.tmp\") or exit 1; "+
		"print F $p; close F; rename(\"$f.tmp\", $f) } my $m=$ARGV[0]; "+body+"' \"$m\" </dev/null >/dev/null 2>&1"+amp+"\n"+
		"i=0\n"+
		"while [ ! -s \"$m\" ]; do i=$((i+1)); [ $i -gt 1000 ] && exit 3; /bin/sleep 0.01; done\n"+
		"exit 0\n")
	_, err := traceScriptAttempt(t, []string{"/bin/sh", script})
	ours := recordedPIDs(t, m, m+".child")
	if len(ours) == 0 {
		t.Fatalf("setup: the escaped process never came up, so this run says nothing about the trace: %v", err)
	}
	return ours, err
}

// recordedPIDs reads the pids the test's processes wrote, skipping a marker
// that does not exist (the fork-only body writes only one).
func recordedPIDs(t *testing.T, paths ...string) []int {
	t.Helper()
	var out []int
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatalf("read marker %s: %v", p, err)
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil {
			t.Fatalf("marker %s holds %q, not a pid", p, b)
		}
		out = append(out, pid)
	}
	return out
}

// refusalPIDsRe finds the pid list a detach or survivor refusal names.
var refusalPIDsRe = regexp.MustCompile(`pids \[([0-9 ]*)\]`)

// assertRefusalIsOurs passes only a refusal to attest that is about THIS
// test's processes.
//
// ANY refusal to attest is the right one, and which fires is a race: the
// detached-at-exit check, the survivor check, the drain, and -- after twelve
// hours of test processes on one box -- the pid-counter-wrap check (skipped
// as untestable) all fire here. Enumerating their wordings made this fail on
// a correct refusal it had not anticipated, so the decision is asked for
// (ErrNotAttestable) and not the cause. A setup failure that never traced
// carries no sentinel and still fails this.
//
// But on a shared worker another run's orphan looks exactly like this one
// (same image, no terminal, same user, off launchd), and the sweep rightly
// takes it in. A refusal that names only strangers' pids would pass this
// test while the trace missed the orphan it was written about. So when the
// refusal names pids, one of them must be ours. A refusal that names none
// (the drain) is accepted on the sentinel alone.
func assertRefusalIsOurs(t *testing.T, err error, ours []int) {
	t.Helper()
	if why := refusalIsOurs(err, ours); why != "" {
		t.Fatalf("%s: %v", why, err)
	}
}

// refusalIsOurs is assertRefusalIsOurs as a value: "" when err is a refusal
// about one of ours, otherwise why it is not.
func refusalIsOurs(err error, ours []int) string {
	if !errors.Is(err, ErrNotAttestable) {
		return "the trace was refused, but not as a refusal to attest (a setup failure would look like this)"
	}
	lists := refusalPIDsRe.FindAllStringSubmatch(err.Error(), -1)
	if len(lists) == 0 {
		return ""
	}
	for _, l := range lists {
		for _, f := range strings.Fields(l[1]) {
			for _, pid := range ours {
				if f == strconv.Itoa(pid) {
					return ""
				}
			}
		}
	}
	return fmt.Sprintf("the refusal names only processes this test did not start (ours: %v); it was refused "+
		"for someone else's orphan and says nothing about this one", ours)
}

// The negative control for the isolation above: a refusal naming only a
// stranger's pid is not a pass, one naming ours beside a stranger's is, and
// one that names no pids rests on the sentinel.
func TestRefusalAboutOnlyStrangersIsNotOurs(t *testing.T) {
	t.Parallel()
	ours := []int{4242, 4243}
	detach := func(pids string) error {
		return notAttestableFor(ErrUndecidedStrangers, "macOS process tracing: 1 process(es) this trace could not "+
			"rule out as the command's (pids ["+pids+"]) had left its process group before it exited")
	}
	if why := refusalIsOurs(detach("9001"), ours); why == "" {
		t.Fatal("a refusal naming only a stranger's orphan passed as this test's")
	}
	if why := refusalIsOurs(detach("424"), ours); why == "" {
		t.Fatal("a pid that merely shares a prefix with ours passed as ours")
	}
	if why := refusalIsOurs(detach("9001 4243"), ours); why != "" {
		t.Fatalf("a refusal naming ours beside a stranger's was rejected: %s", why)
	}
	if why := refusalIsOurs(notAttestable("reports were still arriving"), ours); why != "" {
		t.Fatalf("a refusal that names no pids was rejected: %s", why)
	}
	if why := refusalIsOurs(errors.New("sandbox-exec is not usable (pids [4242])"), ours); why == "" {
		t.Fatal("a setup failure passed as a refusal to attest")
	}
}
