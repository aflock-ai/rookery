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

// jade:ring local

package cilockd

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

const (
	testDaemonPID = 4100
	estab         = 5 // MIB_TCP_STATE_ESTAB
)

type tableRow struct {
	pid, state uint32
}

// fakeResolver is a connection table keyed by "local->remote" plus the
// answer it gives. It records every peer tuple it resolved.
type fakeResolver struct {
	mu       sync.Mutex
	rows     map[string]tableRow
	answer   Caller
	elevated bool
	err      error
	asked    []string
	block    chan struct{}
}

func tupleKey(l, r netip.AddrPort) string { return l.String() + "->" + r.String() }

// LookupTuple is W05's contract: the daemon's row must be ESTABLISHED and
// owned by serverPID before the peer's row is read.
func (f *fakeResolver) LookupTuple(l, r netip.AddrPort, serverPID uint32) (Caller, bool, error) {
	if row, ok := f.rows[tupleKey(l, r)]; !ok || row.pid != serverPID || row.state != estab {
		return Caller{}, false, peerErr(reasonSelfNotEstablished, "our row for %s->%s", l, r)
	}
	f.mu.Lock()
	f.asked = append(f.asked, tupleKey(r, l))
	f.mu.Unlock()
	if f.block != nil {
		<-f.block
	}
	return f.answer, f.elevated, f.err
}

// daemonHolds is the table when the daemon (pid testDaemonPID) holds an
// established connection daemonEnd<-clientEnd.
func daemonHolds() *fakeResolver {
	return &fakeResolver{
		rows:   map[string]tableRow{tupleKey(daemonEnd, clientEnd): {testDaemonPID, estab}},
		answer: userA,
	}
}

func fixedPID(pid uint32) func() (uint32, error) { return func() (uint32, error) { return pid, nil } }

// ask runs one request through handle over an in-memory pipe and returns the
// reply bytes. A closed-with-no-reply request returns nil.
func ask(t *testing.T, s *peerService, clientPID uint32, req []byte) []byte {
	t.Helper()
	srv, cli := net.Pipe()
	done := make(chan struct{})
	go func() { s.handle(srv, clientPID); close(done) }()
	_ = cli.SetDeadline(time.Now().Add(5 * time.Second))
	if req != nil {
		if _, err := cli.Write(req); err != nil {
			<-done
			return nil
		}
	}
	// The daemon reads exactly one reply.
	reply := make([]byte, peerReplyLen)
	n, err := io.ReadFull(cli, reply)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("read reply: %v", err)
	}
	reply = reply[:n]
	_ = cli.Close()
	<-done
	if len(reply) == 0 {
		return nil
	}
	return reply
}

func goodRequest(t *testing.T) []byte {
	b, err := encodePeerRequest(daemonEnd, clientEnd)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPeerServiceAnswersTheDaemonAboutItsOwnConnection(t *testing.T) {
	r := daemonHolds()
	r.elevated = true
	c, elevated, err := decodePeerReply(ask(t, newPeerService(r, fixedPID(testDaemonPID)), testDaemonPID, goodRequest(t)))
	if err != nil || c != userA || !elevated {
		t.Fatalf("got %+v elevated=%v err=%v, want %+v elevated", c, elevated, err, userA)
	}
	// It resolved the PEER's end (client->daemon), not the daemon's own.
	if len(r.asked) != 1 || r.asked[0] != tupleKey(clientEnd, daemonEnd) {
		t.Fatalf("resolved %v, want only the peer's row", r.asked)
	}
}

// Attacker: any process that is not the one the service manager names as
// cilockd, including one that gets past the pipe DACL.
func TestPeerServiceRefusesAnyClientButTheDaemon(t *testing.T) {
	for name, tc := range map[string]struct {
		client uint32
		daemon func() (uint32, error)
	}{
		"other pid":           {testDaemonPID + 1, fixedPID(testDaemonPID)},
		"daemon stopped":      {0, fixedPID(0)},
		"service query fails": {testDaemonPID, func() (uint32, error) { return 0, errors.New("access denied") }},
	} {
		r := daemonHolds()
		if got := ask(t, newPeerService(r, tc.daemon), tc.client, goodRequest(t)); got != nil {
			t.Errorf("%s: replied %d bytes, want close with no reply", name, len(got))
		}
		if len(r.asked) != 0 {
			t.Errorf("%s: resolved %v for a refused client", name, r.asked)
		}
	}
}

// Attacker: the daemon itself (compromised), asking about a connection that
// is not its own, or one that is closing.
func TestPeerServiceRefusesTuplesTheDaemonDoesNotHold(t *testing.T) {
	other := netip.MustParseAddrPort("127.0.0.1:50999")
	for name, row := range map[string]*tableRow{
		"two other processes": {testDaemonPID + 7, estab},
		"closed (TIME_WAIT)":  {0, 11},
		"closing (FIN_WAIT)":  {testDaemonPID, 6},
		"no such connection":  nil,
	} {
		r := daemonHolds()
		delete(r.rows, tupleKey(daemonEnd, clientEnd))
		if row != nil {
			r.rows[tupleKey(daemonEnd, other)] = *row
		}
		req, _ := encodePeerRequest(daemonEnd, other)
		if got := ask(t, newPeerService(r, fixedPID(testDaemonPID)), testDaemonPID, req); got != nil {
			t.Errorf("%s: replied, want close with no reply", name)
		}
		if len(r.asked) != 0 {
			t.Errorf("%s: resolved %v", name, r.asked)
		}
	}
}

// Attacker: the request bytes. Only exactly one 12-byte request is read.
func TestPeerServiceClosesMalformedRequests(t *testing.T) {
	good := goodRequest(t)
	for name, req := range map[string][]byte{
		"nothing":    nil,
		"short":      good[:6],
		"oversized":  append(append([]byte{}, good...), make([]byte, 500)...),
		"with a pid": append(append([]byte{}, good...), 0x10, 0x27, 0, 0),
		"not v4":     withBytes(good, 0, 10),
	} {
		r := daemonHolds()
		s := newPeerService(r, fixedPID(testDaemonPID))
		s.budget = 200 * time.Millisecond
		if got := ask(t, s, testDaemonPID, req); got != nil {
			t.Errorf("%s: replied, want close with no reply", name)
		}
		if len(r.asked) != 0 {
			t.Errorf("%s: resolved %v", name, r.asked)
		}
	}
}

// The resolver's refusals (pid reused, owner exited, unreadable token) reach
// the daemon as their audit code and nothing else.
func TestPeerServiceRelaysResolverRefusals(t *testing.T) {
	for _, reason := range []string{reasonSourcesDisagree, "peer-owner-exited", reasonPeerNotEstablished, reasonPeerIdentityUnreadable} {
		r := daemonHolds()
		r.err = peerErr(reason, "detail with pid 4242")
		c, _, err := decodePeerReply(ask(t, newPeerService(r, fixedPID(testDaemonPID)), testDaemonPID, goodRequest(t)))
		if !isReason(err, reason) || c != (Caller{}) {
			t.Errorf("%s: got %+v %v", reason, c, err)
		}
	}
}

// A daemon that restarted while the request was in flight is a different
// process: the answer is withheld.
func TestPeerServiceWithholdsWhenTheDaemonChanged(t *testing.T) {
	calls := 0
	pid := func() (uint32, error) {
		calls++
		if calls > 1 {
			return testDaemonPID + 1, nil
		}
		return testDaemonPID, nil
	}
	if got := ask(t, newPeerService(daemonHolds(), pid), testDaemonPID, goodRequest(t)); got != nil {
		t.Fatal("replied after the service manager named another daemon process")
	}
}

// A stuck resolver holds a slot; once every slot is held further requests
// are closed at once rather than queued behind it.
func TestPeerServiceCapsInFlightRequests(t *testing.T) {
	r := daemonHolds()
	r.block = make(chan struct{})
	s := newPeerService(r, fixedPID(testDaemonPID))
	var wg sync.WaitGroup
	for range peerMaxInFlight {
		srv, cli := net.Pipe()
		wg.Add(1)
		go func() { defer wg.Done(); s.handle(srv, testDaemonPID) }()
		_, _ = cli.Write(goodRequest(t))
		defer func() { _ = cli.Close() }()
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(s.slots) < peerMaxInFlight && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	start := time.Now()
	if got := ask(t, s, testDaemonPID, nil); got != nil {
		t.Fatal("an over-cap request was answered")
	}
	if time.Since(start) > time.Second {
		t.Fatalf("an over-cap request waited %s", time.Since(start))
	}
	close(r.block)
	wg.Wait()
}
