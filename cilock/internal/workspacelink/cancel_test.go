// jade:ring local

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

package workspacelink

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// runningNode is a node whose step writes "started" and then runs until its
// context ends, reporting that end on ended.
func runningNode(t *testing.T) (n *Node, sha string, ended <-chan error) {
	t.Helper()
	src := initRepo(t)
	sha = commit(t, src, "a.txt", "one")
	n = newNode(t, src, grantFor("g1", sha, "test"))
	n.IdleTimeout = 200 * time.Millisecond // a run must outlive the idle bound on reads
	ch := make(chan error, 1)
	n.Run = func(ctx context.Context, _ string, _ []string, logs io.Writer) (int, error) {
		_, _ = fmt.Fprintln(logs, "started")
		<-ctx.Done()
		ch <- ctx.Err()
		return 0, nil
	}
	return n, sha, ch
}

func readFrameFrom(t *testing.T, c net.Conn) frame {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	h, err := ReadHeader(c, StandardLimits)
	if err != nil {
		t.Fatal(err)
	}
	p, err := ReadPayload(c, h)
	if err != nil {
		t.Fatal(err)
	}
	return frame{h.Type, p}
}

func startRun(t *testing.T, c net.Conn) {
	t.Helper()
	for _, f := range []struct {
		typ Type
		p   string
	}{{TypeOffer, "tok-g1"}, {TypeRun, "test"}} {
		if err := WriteFrame(c, StandardLimits, f.typ, []byte(f.p)); err != nil {
			t.Fatal(err)
		}
		if f.typ == TypeOffer {
			ack(t, readFrameFrom(t, c))
		}
	}
	if f := readFrameFrom(t, c); f.Typ != TypeStream || string(f.P) != "started\n" {
		t.Fatalf("first run frame %s %q", f.Typ, f.P)
	}
}

// A Cancel ends the step; the node answers once Run has returned, with a
// killed status and no exit code, and the session goes on.
func TestCancelEndsTheStepAndIsConfirmed(t *testing.T) {
	n, sha, ended := runningNode(t)
	var logged []string
	n.Logf = func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) }
	c, done := serveConn(t, n)
	startRun(t, c)
	time.Sleep(3 * n.IdleTimeout) // longer than the idle bound: a running step's link is not idle
	select {
	case err := <-ended:
		t.Fatalf("the step ended before any cancel: %v", err)
	default:
	}
	if err := WriteFrame(c, StandardLimits, TypeCancel, nil); err != nil {
		t.Fatal(err)
	}
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Fatalf("the step's context ended with %v", err)
	}
	a := ack(t, readFrameFrom(t, c))
	if a.ExitStatus != ExitKilled || a.ExitCode != nil || a.Sha != sha {
		t.Fatalf("ack %+v, want killed with no exit code", a)
	}
	if len(logged) != 1 || !strings.Contains(logged[0], "cancelled") {
		t.Fatalf("the node recorded %q", logged)
	}
	if err := WriteFrame(c, StandardLimits, TypeFetch, nil); err != nil {
		t.Fatal(err)
	}
	if f := readFrameFrom(t, c); f.Typ != TypeFetch {
		t.Fatalf("fetch after a cancel: %s %q", f.Typ, f.P)
	}
	_ = c.Close() // a closed pipe reads as an error or as EOF; either ends the session
	_ = wantDone(t, done, 5*time.Second)
}

// A link lost mid-run ends the step.
func TestLostLinkEndsTheStep(t *testing.T) {
	n, _, ended := runningNode(t)
	c, done := serveConn(t, n)
	startRun(t, c)
	_ = c.Close()
	select {
	case err := <-ended:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("the step's context ended with %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the step outlived its link")
	}
	if err := wantDone(t, done, 5*time.Second); err == nil {
		t.Fatal("a run whose link was lost reported no error")
	}
}

// Anything but Cancel during a run ends the step and is refused.
func TestOtherFrameDuringARunEndsItAndIsRefused(t *testing.T) {
	n, _, ended := runningNode(t)
	c, done := serveConn(t, n)
	startRun(t, c)
	if err := WriteFrame(c, StandardLimits, TypeFetch, nil); err != nil {
		t.Fatal(err)
	}
	<-ended
	f := readFrameFrom(t, c)
	refusal(t, []frame{f}, CodeFrame, "fetch while the step runs")
	if err := wantDone(t, done, 5*time.Second); err == nil {
		t.Fatal("serve accepted a fetch during a run")
	}
}

// A step that ends by itself is answered exited with its code; a Cancel
// before any run is refused, and one that arrives after the run's answer (it
// crossed it on the wire) is dropped, so the session goes on.
func TestExitedStatusAndStrayCancels(t *testing.T) {
	src := initRepo(t)
	sha := commit(t, src, "a.txt", "one")
	n := newNode(t, src, grantFor("g1", sha, "test"))
	frames, err := serve(t, n, (&script{}).send(TypeOffer, "tok-g1").send(TypeRun, "test").send(TypeCancel, "").send(TypeFetch, ""))
	if err != nil {
		t.Fatalf("a cancel after the run's answer ended the session: %v", err)
	}
	run := ack(t, frames[2])
	if run.ExitStatus != ExitExited || run.ExitCode == nil || *run.ExitCode != 3 {
		t.Fatalf("run ack %+v", run)
	}
	if f := frames[len(frames)-1]; f.Typ != TypeFetch {
		t.Fatalf("fetch after a crossed cancel: %s %q", f.Typ, f.P)
	}
	n = newNode(t, src, grantFor("g2", sha, "test"))
	frames, err = serve(t, n, (&script{}).send(TypeOffer, "tok-g2").send(TypeCancel, ""))
	if err == nil {
		t.Fatal("a cancel with no step running was accepted")
	}
	refusal(t, frames, CodeFrame, "cancel with no step running")
}

// A Cancel whose header is split across the step's end is not lost or
// misread: the step answers exited, the rest of the Cancel completes a frame
// the session drops, and the Fetch after it is answered.
func TestCancelSplitAcrossTheStepsEnd(t *testing.T) {
	src := initRepo(t)
	sha := commit(t, src, "a.txt", "one")
	n := newNode(t, src, grantFor("g1", sha, "test"))
	release := make(chan struct{})
	n.Run = func(_ context.Context, _ string, _ []string, logs io.Writer) (int, error) {
		_, _ = fmt.Fprintln(logs, "started")
		<-release
		return 7, nil
	}
	c, done := serveConn(t, n)
	startRun(t, c)
	cancelFrame := hdr(byte(TypeCancel), 0)
	if _, err := c.Write(cancelFrame[:2]); err != nil { // a pipe write returns once the watch has read it
		t.Fatal(err)
	}
	close(release)
	a := ack(t, readFrameFrom(t, c))
	if a.ExitStatus != ExitExited || a.ExitCode == nil || *a.ExitCode != 7 {
		t.Fatalf("ack %+v, want exited 7", a)
	}
	if _, err := c.Write(cancelFrame[2:]); err != nil {
		t.Fatal(err)
	}
	if err := WriteFrame(c, StandardLimits, TypeFetch, nil); err != nil {
		t.Fatal(err)
	}
	if f := readFrameFrom(t, c); f.Typ != TypeFetch {
		t.Fatalf("fetch after a split cancel: %s %q", f.Typ, f.P)
	}
	_ = c.Close()
	_ = wantDone(t, done, 5*time.Second)
}

// A Cancel with a payload is a malformed frame: the step ends and the frame is
// refused, never answered killed.
func TestMalformedCancelIsRefused(t *testing.T) {
	n, _, ended := runningNode(t)
	c, done := serveConn(t, n)
	startRun(t, c)
	if _, err := c.Write(hdr(byte(TypeCancel), 4)); err != nil {
		t.Fatal(err)
	}
	<-ended
	f := readFrameFrom(t, c)
	refusal(t, []frame{f}, CodeFrame, "cap")
	if err := wantDone(t, done, 5*time.Second); err == nil {
		t.Fatal("serve accepted a malformed cancel")
	}
}
