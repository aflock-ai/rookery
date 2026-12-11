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
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// serveConn runs n.Serve on one end of a pipe and returns the other end plus
// a channel that yields Serve's result.
func serveConn(t *testing.T, n *Node) (net.Conn, <-chan error) {
	t.Helper()
	if n.GrantLog == "" {
		n.GrantLog = filepath.Join(t.TempDir(), "used-grants")
	}
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	done := make(chan error, 1)
	go func() { done <- n.Serve(context.Background(), b) }()
	return a, done
}

func wantDone(t *testing.T, done <-chan error, within time.Duration) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(within):
		t.Fatalf("Serve still running after %s: an idle peer holds the workspace", within)
		return nil
	}
}

func TestIdlePeerIsDroppedAtTheDeadline(t *testing.T) {
	n := newNode(t, initRepo(t))
	n.IdleTimeout = 50 * time.Millisecond
	_, done := serveConn(t, n) // connects and says nothing
	err := wantDone(t, done, 5*time.Second)
	if err == nil || !strings.Contains(err.Error(), "refused (frame)") {
		t.Fatalf("err = %v, want a frame refusal", err)
	}
	// The lock is free again: a second peer is not told "busy".
	_, done2 := serveConn(t, n)
	if err := wantDone(t, done2, 5*time.Second); err != nil && strings.Contains(err.Error(), CodeBusy) {
		t.Fatalf("lock still held after the first peer was dropped: %v", err)
	}
}

func TestSlowDripOfAnOfferIsDropped(t *testing.T) {
	n := newNode(t, initRepo(t))
	n.IdleTimeout = 100 * time.Millisecond
	c, done := serveConn(t, n)
	// One byte every 60ms is inside the per-read idle window, so only the
	// bound on how long a peer may take to present its grant stops it.
	go func() {
		for i := 0; i < 50; i++ {
			if _, err := c.Write([]byte{byte(TypeOffer)}); err != nil {
				return
			}
			time.Sleep(60 * time.Millisecond)
		}
	}()
	if err := wantDone(t, done, 3*time.Second); err == nil {
		t.Fatal("slow drip accepted")
	}
}

func TestBundleReadIsBoundedByTheGrant(t *testing.T) {
	src := initRepo(t)
	sha := commit(t, src, "a.txt", "one")
	n := newNode(t, initRepo(t), grantFor("g1", sha, "test"))
	n.IdleTimeout = time.Second
	// Grant expires 300ms from "now"; the clock is the test clock, so the
	// remaining life is what the node converts into a read bound.
	n.Verifier = fakeVerifier{"tok": func() Grant {
		g := grantFor("g1", sha, "test")
		g.ExpiresAt = testNow.Add(300 * time.Millisecond)
		return g
	}()}
	c, done := serveConn(t, n)
	if err := WriteFrame(c, StandardLimits, TypeOffer, []byte("tok")); err != nil {
		t.Fatal(err)
	}
	h, err := ReadHeader(c, StandardLimits) // the whole Ack, so the node is reading by the time the bundle starts
	if err != nil || h.Type != TypeAck {
		t.Fatalf("header %+v err %v, want an ack", h, err)
	}
	if _, err := ReadPayload(c, h); err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = c.Write(hdr(byte(TypePushObjects), 1<<20))
		for i := 0; i < 100; i++ { // dribble well inside the idle window
			if _, err := c.Write([]byte{0}); err != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()
	err = wantDone(t, done, 3*time.Second)
	if err == nil || !strings.Contains(err.Error(), "bundle") {
		t.Fatalf("err = %v, want the bundle read to time out", err)
	}
}

func TestContextCancelInterruptsABlockedRead(t *testing.T) {
	n := newNode(t, initRepo(t))
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- n.Serve(ctx, b) }()
	cancel()
	if err := wantDone(t, done, 5*time.Second); err == nil {
		t.Fatal("cancelled session returned nil")
	}
}

func TestUsedGrantsSurviveARestart(t *testing.T) {
	sha := strings.Repeat("a", 40)
	log := filepath.Join(t.TempDir(), "used-grants")
	first := newNode(t, initRepo(t), grantFor("g1", sha, "test"))
	first.GrantLog = log
	if _, err := serve(t, first, (&script{}).send(TypeOffer, "tok-g1")); err != nil {
		t.Fatal(err)
	}
	// A new process: new Node, same state directory.
	second := newNode(t, initRepo(t), grantFor("g1", sha, "test"), grantFor("g2", sha, "test"))
	second.GrantLog = log
	frames, err := serve(t, second, (&script{}).send(TypeOffer, "tok-g1"))
	if err == nil {
		t.Fatal("a grant used before the restart was accepted again")
	}
	refusal(t, frames, CodeGrant, "already used")
	if _, err := serve(t, second, (&script{}).send(TypeOffer, "tok-g2")); err != nil {
		t.Fatalf("a fresh grant was refused after restart: %v", err)
	}
}

func TestExpiredGrantsLeaveTheLog(t *testing.T) {
	log := filepath.Join(t.TempDir(), "used-grants")
	u := &usedGrants{}
	if ok, err := u.claim(log, "old", testNow.Add(time.Minute), testNow); !ok || err != nil {
		t.Fatalf("claim: %v %v", ok, err)
	}
	later := testNow.Add(time.Hour)
	v := &usedGrants{}
	if ok, err := v.claim(log, "new", later.Add(time.Minute), later); !ok || err != nil {
		t.Fatalf("claim: %v %v", ok, err)
	}
	if len(v.seen) != 1 {
		t.Errorf("expired entry kept: %v", v.seen)
	}
}

// A node whose clock is set back after a grant has expired and left the log
// must not take that grant again (formal/pushgate-compute,
// replay_after_clock_rollback). The attacker holds a captured grant and can
// move the node's clock (a forged NTP answer, a host reset) but not its log.
func TestClockRollbackDoesNotReopenAUsedGrant(t *testing.T) {
	exp := testNow.Add(5 * time.Minute)
	later := testNow.Add(time.Hour)  // g1 has expired and is pruned
	back := testNow.Add(time.Minute) // the clock is set back to before g1's expiry
	for name, restart := range map[string]bool{"same process": false, "after a restart": true} {
		t.Run(name, func(t *testing.T) {
			log := filepath.Join(t.TempDir(), "used-grants")
			u := &usedGrants{}
			if ok, err := u.claim(log, "g1", exp, testNow); !ok || err != nil {
				t.Fatalf("first use: %v %v", ok, err)
			}
			if restart {
				u = &usedGrants{}
			}
			if ok, err := u.claim(log, "g2", later.Add(time.Minute), later); !ok || err != nil {
				t.Fatalf("a fresh grant later: %v %v", ok, err)
			}
			if restart {
				u = &usedGrants{}
			}
			ok, err := u.claim(log, "g1", exp, back)
			if ok {
				t.Fatal("a used grant was accepted again after the clock went back")
			}
			if err == nil || !errors.Is(err, ErrGrant) || !strings.Contains(err.Error(), "clock") {
				t.Fatalf("err = %v, want a grant refusal naming the clock", err)
			}
			// A grant still good by the highest time the node has read is
			// taken: the high-water mark refuses only what has expired by it.
			if ok, err := u.claim(log, "g3", later.Add(2*time.Minute), back); !ok || err != nil {
				t.Fatalf("a grant live by the high-water mark: %v %v", ok, err)
			}
		})
	}
}

// The mark is wall time. A time.Now reading carries a monotonic one, and Go
// compares two such readings by it alone, so a wall clock set back would still
// read as later and lower the mark. Every reading the mark takes must have it
// stripped; "m=" is how a monotonic reading prints.
func TestClockMarkHoldsNoMonotonicReading(t *testing.T) {
	log := filepath.Join(t.TempDir(), "used-grants")
	u := &usedGrants{}
	for _, id := range []string{"g1", "g2"} { // the first loads the log, the second only advances
		if ok, err := u.claim(log, id, time.Now().Add(time.Minute), time.Now()); !ok || err != nil {
			t.Fatalf("%s: %v %v", id, ok, err)
		}
		if s := u.high.String(); strings.Contains(s, "m=") {
			t.Fatalf("after %s the mark %s carries a monotonic reading", id, s)
		}
	}
}

// The clock refusal reaches the agent as a grant refusal that names it, not
// as a failure to write the log.
func TestClockRollbackRefusalOverTheLink(t *testing.T) {
	sha := strings.Repeat("a", 40)
	n := newNode(t, initRepo(t), grantFor("g1", sha, "test"))
	n.GrantLog = filepath.Join(t.TempDir(), "used-grants")
	n.Now = func() time.Time { return testNow.Add(time.Hour) }
	if _, err := n.used.claim(n.GrantLog, "warm", testNow.Add(time.Hour+time.Minute), testNow.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	n.Now = func() time.Time { return testNow } // set back; g1 expires testNow+5m
	frames, err := serve(t, n, (&script{}).send(TypeOffer, "tok-g1"))
	if err == nil {
		t.Fatal("a grant expired by the node's high-water mark was accepted")
	}
	refusal(t, frames, CodeGrant, "clock")
}

func TestUnwritableGrantLogRefusesTheGrant(t *testing.T) {
	sha := strings.Repeat("a", 40)
	n := newNode(t, initRepo(t), grantFor("g1", sha, "test"))
	n.GrantLog = filepath.Join(t.TempDir(), "no-such-dir", "used-grants")
	frames, err := serve(t, n, (&script{}).send(TypeOffer, "tok-g1"))
	if err == nil {
		t.Fatal("a grant was accepted that could not be remembered")
	}
	refusal(t, frames, CodeGrant, "remember")
}

func TestTornLogLineIsIgnored(t *testing.T) {
	log := filepath.Join(t.TempDir(), "used-grants")
	u := &usedGrants{}
	if _, err := u.claim(log, "g1", testNow.Add(time.Minute), testNow); err != nil {
		t.Fatal(err)
	}
	// Power cut mid-write: the record is whole but for its newline, and was never acked.
	appendRaw(t, log, fmt.Sprintf("\ng2 %d", testNow.Add(time.Minute).Unix()))
	v := &usedGrants{}
	if ok, err := v.claim(log, "g2", testNow.Add(time.Minute), testNow); !ok || err != nil {
		t.Fatalf("g2 was refused on the strength of a torn record: ok=%v err=%v", ok, err)
	}
	v = &usedGrants{}
	if ok, err := v.claim(log, "g1", testNow.Add(time.Minute), testNow); ok || err != nil {
		t.Fatalf("g1 replay: ok=%v err=%v", ok, err)
	}
}

func appendRaw(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
}

func TestNetworkLinkWithoutAGrantLogIsRefused(t *testing.T) {
	n := newNode(t, initRepo(t), grantFor("g1", strings.Repeat("a", 40), "test"))
	a, b := net.Pipe() // a net.Conn has deadlines, which is what marks a network link
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	done := make(chan error, 1)
	go func() { done <- n.Serve(context.Background(), b) }()
	h, err := ReadHeader(a, StandardLimits)
	if err != nil || h.Type != TypeRefusal {
		t.Fatalf("header %+v err %v, want a refusal before any offer", h, err)
	}
	p, _ := ReadPayload(a, h)
	if !strings.Contains(string(p), "GrantLog") {
		t.Fatalf("refusal %q does not name the missing log", p)
	}
	if err := wantDone(t, done, 5*time.Second); err == nil {
		t.Fatal("served with nowhere to remember grants")
	}
}

func TestGrantLogStaysBounded(t *testing.T) {
	log := filepath.Join(t.TempDir(), "used-grants")
	u := &usedGrants{}
	for i := 0; i < compactEvery-1; i++ {
		if _, err := u.claim(log, fmt.Sprintf("old%d", i), testNow.Add(time.Second), testNow); err != nil {
			t.Fatal(err)
		}
	}
	later := testNow.Add(time.Hour) // all of those have expired
	if _, err := u.claim(log, "new", later.Add(time.Minute), later); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(b), " ") - strings.Count(string(b), clockRecord+" "); got != 1 {
		t.Fatalf("log holds %d records after compaction, want 1:\n%s", got, b)
	}
}
