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

package cilockd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
)

// The accept decision of formal/cilockd-admission (ACC-1 to ACC-4), split in
// two: what is decided when the TCP connection is accepted, before any HTTP
// is read (admitConn), and what is decided per request (routeVerdict, ACC-2
// and ACC-5). decideAccept composes them so the differential test can replay
// every case of the model through the same two functions the daemon runs.

// peerClass is the class of the peer's uid that ACC-4 closes on.
type peerClass string

const (
	peerOrdinary peerClass = "ordinary"
	peerDaemon   peerClass = "daemon"
	peerRoot     peerClass = "root"
	peerOverflow peerClass = "overflow"
	peerRunner   peerClass = "runner"
)

// accept-time audit reasons for a uid class (cilockd.md §3.3); the lookup's
// own reasons are PeerError reasons.
const (
	reasonDaemonUID = "daemon-uid"
	reasonRootUID   = "uid-0"
	reasonRunnerUID = "runner-uid"
)

// uidPolicy names the uids closed at accept besides 0 and overflowuid, which
// the lookup refuses itself.
type uidPolicy struct {
	daemon string
	runner map[string]bool // option b runner accounts; empty under option a
}

func (p uidPolicy) classify(uid string) peerClass {
	switch {
	case uid == "0":
		return peerRoot
	case uid == p.daemon:
		return peerDaemon
	case p.runner[uid]:
		return peerRunner
	}
	return peerOrdinary
}

// admitConn is the accept-time half (ACC-1, ACC-3, ACC-4). With the self-test
// passed it returns the verified caller or a reason to close. With the
// self-test failed it reads no uid, because the lookup is what failed, and
// admits any loopback peer with no caller (ACC-2); the handler then serves it
// only the self-test-failed status reply.
func admitConn(loopback, selfTestPassed bool, lookup func() (mcptools.Caller, error), p uidPolicy) (*mcptools.Caller, string) {
	if !loopback {
		return nil, reasonNotLoopback
	}
	if !selfTestPassed {
		return nil, ""
	}
	c, err := lookup()
	if err != nil {
		var pe *PeerError
		if errors.As(err, &pe) {
			return nil, pe.Reason
		}
		return nil, reasonLookupError
	}
	switch p.classify(c.UID) {
	case peerOrdinary:
		return &c, ""
	case peerRoot:
		return nil, reasonRootUID
	case peerDaemon:
		return nil, reasonDaemonUID
	default:
		return nil, reasonRunnerUID
	}
}

// route is the class of what a request asks for.
type route string

const (
	routeStatus     route = "status" // what a failed self-test still answers (structural.go)
	routeStructural route = "structural"
	routeOther      route = "attestRun" // every route outside the two sets
)

// routeVerdict is the per-request half (ACC-2, ACC-5): nil serves the request.
// caller is nil when the connection was admitted under a failed self-test.
func routeVerdict(selfTestPassed bool, caller *mcptools.Caller, registered bool, r route) *Refusal {
	switch {
	case !selfTestPassed:
		if r == routeStatus {
			return nil
		}
		return selfTestRefusal()
	case caller == nil:
		// Admitted while the self-test was failing; the uid was never read.
		return peerIdentityRefusal()
	case !registered && r == routeOther:
		return unregisteredRefusal()
	}
	return nil
}

const (
	// CodeCallerUnregistered is ACC-5's refusal (cilockd.md §4.5).
	CodeCallerUnregistered = "daemon-caller-unregistered"
	// CodePeerIdentityUnavailable answers a request on a connection whose
	// caller was never identified (cilockd.md §4.5).
	CodePeerIdentityUnavailable = "daemon-peer-identity-unavailable"
)

func unregisteredRefusal() *Refusal {
	return newRefusal(CodeCallerUnregistered, "principal", ActorHuman,
		"this uid has no registration entry on this machine; enroll the agent with cilock enroll agent --tenant <tenant-uuid>", nil)
}

func peerIdentityRefusal() *Refusal {
	return newRefusal(CodePeerIdentityUnavailable, "caller-identity", ActorHuman,
		"cilockd could not identify the caller of this connection; reconnect, and run cilock daemon status if it persists", nil)
}

// identifiedConn carries what admitConn decided to the HTTP server.
type identifiedConn struct {
	net.Conn
	caller *mcptools.Caller
}

// identifyingListener closes refused connections before any byte of HTTP is
// read (cilockd.md §3.1, §3.3) and hands the rest on with their caller.
type identifyingListener struct {
	net.Listener
	id     *Identity
	lookup PeerLookup // nil when NewPeerLookup failed: every connection closes
	policy uidPolicy
	log    io.Writer
}

// IdentifyingListener wraps ln. A nil lookup (no lookup on this OS, or one
// that failed to build) closes every connection while the self-test passes,
// which it then cannot.
func IdentifyingListener(ln net.Listener, id *Identity, lookup PeerLookup, log io.Writer) net.Listener {
	return &identifyingListener{Listener: ln, id: id, lookup: lookup, log: log,
		policy: uidPolicy{daemon: strconv.Itoa(os.Getuid())}}
}

func (l *identifyingListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		caller, reason := l.admit(c)
		if reason == "" {
			return &identifiedConn{Conn: c, caller: caller}, nil
		}
		if l.log != nil {
			_, _ = fmt.Fprintf(l.log, "cilockd: closed at accept: %s (%s)\n", reason, c.RemoteAddr())
		}
		_ = c.Close()
	}
}

func (l *identifyingListener) admit(c net.Conn) (*mcptools.Caller, string) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return nil, reasonLookupError
	}
	return admitConn(isLoopbackConn(tc), l.id.Passed(), func() (mcptools.Caller, error) {
		if l.lookup == nil {
			return mcptools.Caller{}, peerErr(reasonLookupError, "no peer lookup")
		}
		return l.lookup.Lookup(tc)
	}, l.policy)
}

func isLoopbackConn(c *net.TCPConn) bool {
	la, err1 := netip.ParseAddrPort(c.LocalAddr().String())
	ra, err2 := netip.ParseAddrPort(c.RemoteAddr().String())
	return err1 == nil && err2 == nil && la.Addr().Unmap().IsLoopback() && ra.Addr().Unmap().IsLoopback()
}

// ConnContext puts the connection's verified caller on every request's
// context (cilockd.md §3.3, "Once per connection, used per request"). A
// connection admitted without one carries none, and the handler refuses.
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	if ic, ok := c.(*identifiedConn); ok && ic.caller != nil {
		return mcptools.WithCaller(ctx, *ic.caller)
	}
	return ctx
}
