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

// The Windows caller lookup, as pure functions over bytes and facts
// (docs/design/cilockd/windows.md §4.1, W04). No build tag: it is decided
// and tested on every host, the way P05 part 1 is. The Windows file that
// calls the APIs (W05) feeds these functions and decides nothing itself.

import (
	"net/netip"
	"strconv"
	"strings"
)

// The accept model's constructor names (formal/cilockd-admission,
// Accept.lean) that the Windows mapping returns. P06 owns the decision over
// them; this file only produces its inputs.
const (
	leanLoopback     = "loopback"
	leanOther        = "other"
	leanUnique       = "unique"
	leanReadError    = "readError"
	leanRegistered   = "registered"
	leanUnregistered = "unregistered"
)

// winSystemPID is the System process; it is never a caller.
const winSystemPID = 4

// reasonPeerOwnerExited is the audit reason Windows adds for a peer whose
// owning process exited before the lookup finished (§2); it maps to the
// model's readError. reasonPeerIdentityUnreadable and peerVerifiedByWindows
// are declared with the resolver's wire format (peerproto.go, W06a).
const reasonPeerOwnerExited = "peer-owner-exited"

// procFacts is what the Windows side read about the peer's pid while holding
// a handle to it (§4.1 steps 5 to 8). An Err field set means that read failed.
type procFacts struct {
	PID       uint32
	OpenErr   error // OpenProcess
	Created   int64 // GetProcessTimes creation, FILETIME
	TimesErr  error
	Exited    bool // the process object is signalled
	SID       string
	Username  string // LookupAccountSid; empty when it does not resolve
	TokenErr  error  // OpenProcessToken or GetTokenInformation(TokenUser)
	Elevated  bool   // recorded, never decided on (decision 3)
	Integrity string // recorded, never decided on
}

// winLookupInput is one lookup's observations, in the order taken.
type winLookupInput struct {
	local, remote netip.AddrPort // our accepted connection's ends
	selfPID       uint32
	before        []winTCPRow // OWNER_MODULE, step 3
	pidRows       []winTCPRow // OWNER_PID, step 3's cross-check
	proc          procFacts   // steps 5 to 8, read against before's pid
	after         []winTCPRow // OWNER_MODULE, step 9
}

func rowsFor(rows []winTCPRow, local, remote netip.AddrPort) []winTCPRow {
	var m []winTCPRow
	for _, r := range rows {
		if r.local == local && r.remote == remote {
			m = append(m, r)
		}
	}
	return m
}

// resolveWindowsPeer is §4.1 steps 1 to 10 as one decision: an identity only
// when every observation agrees, otherwise a *PeerError whose Reason maps to
// exactly one of the model's lookup values (winLookupOutcome).
func resolveWindowsPeer(in winLookupInput) (Caller, error) {
	l, r := in.local, in.remote
	if !l.Addr().Is4() || !r.Addr().Is4() || !l.Addr().IsLoopback() || !r.Addr().IsLoopback() {
		return Caller{}, peerErr(reasonNotLoopback, "local %s remote %s", l, r)
	}
	if err := checkSelfRow(in.before, l, r, in.selfPID); err != nil {
		return Caller{}, err
	}
	peer, err := onePeerRow(in.before, l, r)
	if err != nil {
		return Caller{}, err
	}
	pidPeer, err := onePeerRow(in.pidRows, l, r)
	if err != nil || pidPeer.pid != peer.pid {
		return Caller{}, peerErr(reasonSourcesDisagree, "owner-pid and owner-module tables disagree on %s->%s", r, l)
	}
	if err := checkProcFacts(peer, in.proc); err != nil {
		return Caller{}, err
	}
	if err := checkSelfRow(in.after, l, r, in.selfPID); err != nil {
		return Caller{}, err
	}
	again, err := onePeerRow(in.after, l, r)
	if err != nil {
		return Caller{}, err
	}
	if again.pid != peer.pid || again.created != peer.created {
		return Caller{}, peerErr(reasonSourcesDisagree, "the peer row changed between the two reads")
	}
	return Caller{
		OS: goosWindows, UID: in.proc.SID, Username: in.proc.Username, VerifiedBy: peerVerifiedByWindows,
		Cookie: strconv.FormatUint(uint64(peer.pid), 10) + "@" + strconv.FormatInt(peer.created, 10),
	}, nil
}

// checkProcFacts is steps 5 to 8: the facts are about the row's pid, every
// read succeeded, the process existed when the connection was bound and is
// still alive, and its token named a user.
func checkProcFacts(peer winTCPRow, p procFacts) error {
	switch {
	case p.PID != peer.pid:
		return peerErr(reasonSourcesDisagree, "facts read for pid %d, row names pid %d", p.PID, peer.pid)
	case p.OpenErr != nil:
		return peerErr(reasonPeerIdentityUnreadable, "open pid %d: %v", peer.pid, p.OpenErr)
	case p.TimesErr != nil:
		return peerErr(reasonPeerIdentityUnreadable, "times of pid %d: %v", peer.pid, p.TimesErr)
	case p.Created > peer.created:
		return peerErr(reasonSourcesDisagree, "pid %d was created after the connection was bound", peer.pid)
	case p.Exited:
		return peerErr(reasonPeerOwnerExited, "pid %d that bound the connection has exited", peer.pid)
	case p.TokenErr != nil:
		return peerErr(reasonPeerIdentityUnreadable, "token of pid %d: %v", peer.pid, p.TokenErr)
	case p.SID == "":
		return peerErr(reasonPeerIdentityUnreadable, "token of pid %d named no user", peer.pid)
	}
	return nil
}

// checkSelfRow is step 2: our own end exists once, is ESTABLISHED and is ours.
func checkSelfRow(rows []winTCPRow, l, r netip.AddrPort, self uint32) error {
	own := rowsFor(rows, l, r)
	if len(own) != 1 || own[0].state != winTCPStateEstab || own[0].pid != self {
		return peerErr(reasonSelfNotEstablished, "our row for %s->%s: %d rows", l, r, len(own))
	}
	return nil
}

// onePeerRow is step 4: the one ESTABLISHED row whose ends are ours reversed.
// pid 0 (TIME_WAIT and other ownerless rows) is not established; the System
// pid is never read as a caller.
func onePeerRow(rows []winTCPRow, l, r netip.AddrPort) (winTCPRow, error) {
	m := rowsFor(rows, r, l)
	switch {
	case len(m) == 0:
		return winTCPRow{}, peerErr(reasonLookupError, "no row for %s->%s", r, l)
	case len(m) > 1:
		return winTCPRow{}, peerErr(reasonPeerAmbiguous, "%d rows for %s->%s", len(m), r, l)
	case m[0].state != winTCPStateEstab || m[0].pid == 0:
		return winTCPRow{}, peerErr(reasonPeerNotEstablished, "state %d pid %d", m[0].state, m[0].pid)
	case m[0].pid == winSystemPID:
		return winTCPRow{}, peerErr(reasonPeerIdentityUnreadable, "row owned by the System process")
	}
	return m[0], nil
}

// winLookupOutcome maps a Windows lookup result onto the model's Remote and
// Lookup values (§4.4). It is total: an error this function does not know is
// a readError, never unique.
func winLookupOutcome(err error) (remote, lookup string) {
	if err == nil {
		return leanLoopback, leanUnique
	}
	pe, ok := err.(*PeerError)
	if !ok {
		return leanLoopback, leanReadError
	}
	switch pe.Reason {
	case reasonNotLoopback:
		return leanOther, leanReadError
	case reasonLookupError:
		return leanLoopback, "zeroRows"
	case reasonPeerAmbiguous:
		return leanLoopback, "manyRows"
	case reasonSourcesDisagree:
		return leanLoopback, "sourcesDisagree"
	case reasonPeerNotEstablished:
		return leanLoopback, "notEstablished"
	}
	return leanLoopback, leanReadError
}

// sidClasses names the accounts whose class is not decided by the SID alone.
// At launch daemon holds the cilockd service SID and runner and registered
// are empty (§4.3).
type sidClasses struct{ daemon, runner, registered []string }

// classifySID maps a token user SID onto the model's peer classes (§4.3).
// Anything that is not a canonical SID string is overflow, so an odd
// spelling of a closed SID can never compare unequal and slip past.
func classifySID(sid string, c sidClasses) string {
	has := func(xs []string) bool {
		for _, x := range xs {
			if x == sid {
				return true
			}
		}
		return false
	}
	switch {
	case !canonicalSID(sid) || sid == "S-1-0-0" || sid == "S-1-5-7":
		return "overflow"
	case sid == "S-1-5-18" || sid == "S-1-5-19" || sid == "S-1-5-20":
		return "root"
	case has(c.daemon):
		return "daemon"
	case has(c.runner):
		return "runner"
	case has(c.registered):
		return leanRegistered
	}
	return leanUnregistered
}

// canonicalSID accepts exactly the form ConvertSidToStringSid writes:
// "S-1-", a decimal authority below 2^32 (Windows writes larger authorities
// in hex, 0x..., which real accounts never carry, so that form is refused),
// then one to fifteen decimal 32-bit subauthorities, with no sign and no
// leading zero.
func canonicalSID(s string) bool {
	parts := strings.Split(s, "-")
	if len(parts) < 4 || len(parts) > 18 || parts[0] != "S" || parts[1] != "1" {
		return false
	}
	for _, p := range parts[2:] {
		if p == "" || (len(p) > 1 && p[0] == '0') || strings.TrimLeft(p, "0123456789") != "" {
			return false
		}
		if _, err := strconv.ParseUint(p, 10, 32); err != nil {
			return false
		}
	}
	return true
}
