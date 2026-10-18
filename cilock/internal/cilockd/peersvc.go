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
	"errors"
	"net"
	"net/netip"
	"time"
)

// peerResolver is W05's Resolver as cilockd-peer uses it. The decision below
// has no build tag, so it is tested on every OS against a fake.
type peerResolver interface {
	// LookupTuple names the process at remote on the connection whose local
	// end serverPID owns (windows.md §4.1). The row for local->remote must be
	// ESTABLISHED and owned by serverPID, else the error's Reason is
	// reasonSelfNotEstablished. elevated is the peer token's elevation,
	// recorded and never decided on (decision 3). Any error is a refusal.
	LookupTuple(local, remote netip.AddrPort, serverPID uint32) (c Caller, elevated bool, err error)
}

const (
	peerBudget      = time.Second
	peerMaxInFlight = 8
)

// peerService answers one question for one process: who owns the far end of
// a connection that the daemon itself holds. It is the only privileged
// component of cilock -d on Windows, so it speaks to nobody else and reads
// nothing it does not need.
type peerService struct {
	resolver peerResolver
	// daemonPID is the pid the service manager reports for the running
	// cilockd service. Any error, or a stopped service, closes every request.
	daemonPID func() (uint32, error)
	slots     chan struct{}
	budget    time.Duration
}

func newPeerService(r peerResolver, daemonPID func() (uint32, error)) *peerService {
	return &peerService{resolver: r, daemonPID: daemonPID, slots: make(chan struct{}, peerMaxInFlight), budget: peerBudget}
}

// handle serves one request on conn, whose client process the transport
// reports as clientPID. Every authorization failure closes conn with no
// reply, so a caller that is not the daemon, or asks about a connection the
// daemon does not hold, learns nothing, not even a reason. Only the resolver's
// own refusals are answered, and only to the daemon about its own connection.
func (s *peerService) handle(conn net.Conn, clientPID uint32) {
	defer func() { _ = conn.Close() }()
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		return
	}
	if err := conn.SetDeadline(time.Now().Add(s.budget)); err != nil {
		return
	}
	daemon, err := s.daemonPID()
	if err != nil || daemon == 0 || clientPID != daemon {
		return
	}
	// One read into a buffer one byte longer than a request: a short, long
	// or split request is closed, never reassembled.
	buf := make([]byte, peerRequestLen+1)
	n, err := conn.Read(buf)
	if err != nil || n != peerRequestLen {
		return
	}
	local, remote, err := decodePeerRequest(buf[:n])
	if err != nil {
		return
	}
	// The daemon's end of the tuple must be a live connection the daemon
	// owns, so a daemon cannot ask about two other processes' connection.
	// That refusal is silent too: it answers a question the daemon may not ask.
	c, elevated, rerr := s.resolver.LookupTuple(local, remote, daemon)
	if isPeerReason(rerr, reasonSelfNotEstablished) {
		return
	}
	// The service manager must still name the same process: a daemon that
	// restarted mid-request is not the one that was authorized.
	if again, err := s.daemonPID(); err != nil || again != daemon {
		return
	}
	_, _ = conn.Write(encodePeerReply(c, elevated, rerr))
}

func isPeerReason(err error, reason string) bool {
	var pe *PeerError
	return errors.As(err, &pe) && pe.Reason == reason
}
