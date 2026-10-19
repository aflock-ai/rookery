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

package nodeegress

import (
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

// ledger is what the proxy reports in launch-egress/v1. Every string it
// holds comes from the allowlist or a closed set; refusals are reason codes
// and counts, never the name the agent asked for (ED5).
type ledger struct {
	allowlist []nodeevidence.Endpoint
	inode     uint64
	started   time.Time
	max       int // connection records kept; the endpoint totals stay exact past it

	mu        sync.Mutex
	endpoints []nodeevidence.EgressEndpoint // by allowlist index; Connections 0 is unused
	active    map[*tunnel]struct{}
	done      []nodeevidence.EgressConnection
	omitted   int64
	refused   map[string]int64
}

func newLedger(allowlist []nodeevidence.Endpoint, inode uint64) *ledger {
	l := &ledger{allowlist: allowlist, inode: inode, started: time.Now(), max: nodeevidence.MaxEgressConnections,
		endpoints: make([]nodeevidence.EgressEndpoint, len(allowlist)), active: map[*tunnel]struct{}{}, refused: map[string]int64{}}
	for i, e := range allowlist {
		l.endpoints[i] = nodeevidence.EgressEndpoint{Host: e.Host, Port: e.Port}
	}
	return l
}

// tunnel is one allowed connection. Its byte counters move while it runs,
// so a report taken mid-session reads them as they stand.
type tunnel struct {
	ep       int // allowlist index
	alpn     []string
	opened   time.Time
	up, down atomic.Int64
	last     atomic.Int64 // unix nanos of the last byte either way
}

func (l *ledger) refuse(reason string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.refused[reason]++
}

// Every ledger time is read under l.mu, so the ledger's events are totally
// ordered with its reports and no report holds an event later than its own
// ended_at. Times keep Go's monotonic reading, so no duration goes negative
// when the wall clock steps; report converts them to UTC on the way out.

// open starts a tunnel to allowlist entry ep with the client's offered ALPN.
func (l *ledger) open(ep int, offered []string) *tunnel {
	t := &tunnel{ep: ep, alpn: mapALPN(offered)}
	l.mu.Lock()
	defer l.mu.Unlock()
	t.opened = time.Now()
	t.last.Store(t.opened.UnixNano())
	l.active[t] = struct{}{}
	return t
}

func (l *ledger) finish(t *tunnel) {
	l.mu.Lock()
	defer l.mu.Unlock()
	c := l.record(t, time.Now())
	delete(l.active, t)
	fold(&l.endpoints[t.ep], c)
	if len(l.done) < l.max {
		l.done = append(l.done, c)
	} else {
		l.omitted++
	}
}

func (l *ledger) record(t *tunnel, closed time.Time) nodeevidence.EgressConnection {
	e := l.allowlist[t.ep]
	return nodeevidence.EgressConnection{Host: e.Host, Port: e.Port, ALPN: t.alpn, OpenedAt: t.opened, ClosedAt: closed,
		BytesUp: t.up.Load(), BytesDown: t.down.Load()}
}

func fold(e *nodeevidence.EgressEndpoint, c nodeevidence.EgressConnection) {
	if e.Connections == 0 || c.OpenedAt.Before(e.FirstAt) {
		e.FirstAt = c.OpenedAt
	}
	if c.ClosedAt.After(e.LastAt) {
		e.LastAt = c.ClosedAt
	}
	e.Connections++
	e.BytesUp += c.BytesUp
	e.BytesDown += c.BytesDown
	e.OpenMS += c.ClosedAt.Sub(c.OpenedAt).Milliseconds()
}

// report is the launch-egress/v1 body as of now. Tunnels still open are
// included with closed_at now, so the endpoint totals are exact at any
// moment, not only after the last tunnel ends. The node fills LaunchID and
// ReceiptGitoid.
func (l *ledger) report() nodeevidence.LaunchEgress {
	l.mu.Lock()
	now := time.Now()
	eps := slices.Clone(l.endpoints)
	conns := slices.Clone(l.done)
	omitted := l.omitted
	open := make([]nodeevidence.EgressConnection, 0, len(l.active))
	for t := range l.active {
		c := l.record(t, now)
		fold(&eps[t.ep], c)
		open = append(open, c)
	}
	refused := make([]nodeevidence.EgressRefusal, 0, len(l.refused))
	for r, n := range l.refused {
		refused = append(refused, nodeevidence.EgressRefusal{Reason: r, Count: n})
	}
	l.mu.Unlock()
	slices.SortFunc(open, func(a, b nodeevidence.EgressConnection) int { return a.OpenedAt.Compare(b.OpenedAt) })
	for _, c := range open {
		if len(conns) < l.max {
			conns = append(conns, c)
		} else {
			omitted++
		}
	}
	slices.SortFunc(refused, func(a, b nodeevidence.EgressRefusal) int { return strings.Compare(a.Reason, b.Reason) })
	eps = slices.DeleteFunc(eps, func(e nodeevidence.EgressEndpoint) bool { return e.Connections == 0 })
	for i := range eps {
		eps[i].FirstAt, eps[i].LastAt = eps[i].FirstAt.UTC(), eps[i].LastAt.UTC()
	}
	for i := range conns {
		conns[i].OpenedAt, conns[i].ClosedAt = conns[i].OpenedAt.UTC(), conns[i].ClosedAt.UTC()
	}
	return nodeevidence.LaunchEgress{
		Status: nodeevidence.StatusObserved, ListenerInode: l.inode,
		ProxyAllowlistSHA256: nodeevidence.AllowlistSHA256(l.allowlist), StartedAt: l.started.UTC(), EndedAt: now.UTC(),
		Endpoints: eps, Connections: conns, ConnectionsOmitted: omitted, Refused: refused,
	}
}

// mapALPN maps client-offered protocol identifiers onto the closed set,
// deduplicated, in the order h2, http/1.1, other.
func mapALPN(offered []string) []string {
	var has [3]bool
	for _, a := range offered {
		switch a {
		case nodeevidence.ALPNH2:
			has[0] = true
		case nodeevidence.ALPNHTTP11:
			has[1] = true
		default:
			has[2] = true
		}
	}
	out := []string{}
	for i, v := range []string{nodeevidence.ALPNH2, nodeevidence.ALPNHTTP11, nodeevidence.ALPNOther} {
		if has[i] {
			out = append(out, v)
		}
	}
	return out
}
