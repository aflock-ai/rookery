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
	"net/netip"
	"testing"
)

const (
	tDaemonSID = "S-1-5-80-1111111111-2222222222-3333333333-4111111111-555555555"
	tUserSID   = "S-1-5-21-1004336348-1177238915-682003330-1001"
	tSelfPID   = 4100
	tPeerPID   = 7300
	tBound     = int64(133_700_000_000_000_000) // a FILETIME in 2024
)

var (
	tLocal  = netip.MustParseAddrPort("127.0.0.1:7717")
	tRemote = netip.MustParseAddrPort("127.0.0.1:50123")
)

// okInput is one lookup in which every observation agrees: the base every
// fixture below changes in exactly one place.
func okInput() winLookupInput {
	self := winTCPRow{local: tLocal, remote: tRemote, state: winTCPStateEstab, pid: tSelfPID, created: tBound}
	peer := winTCPRow{local: tRemote, remote: tLocal, state: winTCPStateEstab, pid: tPeerPID, created: tBound + 10}
	other := winTCPRow{local: netip.MustParseAddrPort("127.0.0.1:50999"), remote: tLocal, state: winTCPStateEstab, pid: 9}
	return winLookupInput{
		local: tLocal, remote: tRemote, selfPID: tSelfPID,
		before:  []winTCPRow{self, peer, other},
		pidRows: []winTCPRow{self, {local: tRemote, remote: tLocal, state: winTCPStateEstab, pid: tPeerPID}},
		proc:    procFacts{PID: tPeerPID, Created: tBound - 1_000, SID: tUserSID, Username: `HOST\dev`},
		after:   []winTCPRow{self, peer},
	}
}

func reasonOf(err error) string {
	var pe *PeerError
	if errors.As(err, &pe) {
		return pe.Reason
	}
	return ""
}

func TestWindowsResolveServesTheAgreeingPeer(t *testing.T) {
	c, err := resolveWindowsPeer(okInput())
	if err != nil {
		t.Fatal(err)
	}
	want := Caller{OS: "windows", UID: tUserSID, Username: `HOST\dev`, VerifiedBy: peerVerifiedByWindows, Cookie: "7300@133700000000000010"}
	if c != want {
		t.Fatalf("got %+v, want %+v", c, want)
	}
}

// Every fixture differs from okInput in one observation, so each one is the
// only reason its lookup is refused. In particular "pid reused" differs only
// in the process creation time: a mutant that drops the creation-time check
// returns an identity there and fails this test.
func TestWindowsResolveRefusesEachDisagreement(t *testing.T) {
	peerAt := func(in *winLookupInput) *winTCPRow { return &in.before[1] }
	cases := map[string]struct {
		mut    func(*winLookupInput)
		reason string
		lookup string
	}{
		"non-loopback local": {func(in *winLookupInput) { in.local = netip.MustParseAddrPort("10.0.0.5:7717") }, reasonNotLoopback, ""},
		"ipv6 loopback":      {func(in *winLookupInput) { in.remote = netip.MustParseAddrPort("[::1]:50123") }, reasonNotLoopback, ""},
		"our row not ours":   {func(in *winLookupInput) { in.before[0].pid = 1 }, reasonSelfNotEstablished, "readError"},
		"our row gone":       {func(in *winLookupInput) { in.before = in.before[1:] }, reasonSelfNotEstablished, "readError"},
		"no peer row":        {func(in *winLookupInput) { in.before = in.before[:1] }, reasonLookupError, "zeroRows"},
		"two peer rows":      {func(in *winLookupInput) { in.before = append(in.before, in.before[1]) }, reasonPeerAmbiguous, "manyRows"},
		"time-wait pid 0": {func(in *winLookupInput) { p := peerAt(in); p.state, p.pid = 11, 0 },
			reasonPeerNotEstablished, "notEstablished"},
		"pid 0 established": {func(in *winLookupInput) { peerAt(in).pid = 0 }, reasonPeerNotEstablished, "notEstablished"},
		"system pid": {func(in *winLookupInput) {
			peerAt(in).pid = winSystemPID
			in.pidRows[1].pid = winSystemPID
			in.proc.PID = winSystemPID
		}, reasonPeerIdentityUnreadable, "readError"},
		"pid tables differ":   {func(in *winLookupInput) { in.pidRows[1].pid = tPeerPID + 1 }, reasonSourcesDisagree, "sourcesDisagree"},
		"pid table missing":   {func(in *winLookupInput) { in.pidRows = in.pidRows[:1] }, reasonSourcesDisagree, "sourcesDisagree"},
		"facts for another":   {func(in *winLookupInput) { in.proc.PID = tPeerPID + 1 }, reasonSourcesDisagree, "sourcesDisagree"},
		"pid reused":          {func(in *winLookupInput) { in.proc.Created = peerAt(in).created + 1 }, reasonSourcesDisagree, "sourcesDisagree"},
		"open failed":         {func(in *winLookupInput) { in.proc.OpenErr = errors.New("access denied") }, reasonPeerIdentityUnreadable, "readError"},
		"times failed":        {func(in *winLookupInput) { in.proc.TimesErr = errors.New("x") }, reasonPeerIdentityUnreadable, "readError"},
		"owner exited":        {func(in *winLookupInput) { in.proc.Exited = true }, reasonPeerOwnerExited, "readError"},
		"token unreadable":    {func(in *winLookupInput) { in.proc.TokenErr = errors.New("x") }, reasonPeerIdentityUnreadable, "readError"},
		"token names nobody":  {func(in *winLookupInput) { in.proc.SID = "" }, reasonPeerIdentityUnreadable, "readError"},
		"peer gone at reread": {func(in *winLookupInput) { in.after = in.after[:1] }, reasonLookupError, "zeroRows"},
		"pid changed at reread": {func(in *winLookupInput) { in.after[1].pid = tPeerPID + 2 },
			reasonSourcesDisagree, "sourcesDisagree"},
		"rebound at reread": {func(in *winLookupInput) { in.after[1].created++ }, reasonSourcesDisagree, "sourcesDisagree"},
		"closed at reread":  {func(in *winLookupInput) { in.after[1].state = 8 }, reasonPeerNotEstablished, "notEstablished"},
		"our row at reread": {func(in *winLookupInput) { in.after[0].state = 8 }, reasonSelfNotEstablished, "readError"},
	}
	for name, tc := range cases {
		in := okInput()
		in.before = append([]winTCPRow(nil), in.before...)
		in.after = append([]winTCPRow(nil), in.after...)
		in.pidRows = append([]winTCPRow(nil), in.pidRows...)
		tc.mut(&in)
		c, err := resolveWindowsPeer(in)
		if err == nil {
			t.Errorf("%s: served %+v", name, c)
			continue
		}
		if got := reasonOf(err); got != tc.reason {
			t.Errorf("%s: reason %q, want %q", name, got, tc.reason)
		}
		if c != (Caller{}) {
			t.Errorf("%s: a refusal carried a partial caller %+v", name, c)
		}
		remote, lookup := winLookupOutcome(err)
		if tc.lookup == "" {
			if remote != "other" {
				t.Errorf("%s: remote %q, want other", name, remote)
			}
		} else if lookup != tc.lookup {
			t.Errorf("%s: lookup %q, want %q", name, lookup, tc.lookup)
		}
	}
}

func TestWindowsLookupOutcomeIsTotalAndNeverUnique(t *testing.T) {
	for _, err := range []error{errors.New("plain"), &PeerError{Reason: "made-up"}, &PeerError{Reason: reasonOverflowUID}} {
		if _, l := winLookupOutcome(err); l != "readError" {
			t.Errorf("%v mapped to %q", err, l)
		}
	}
}

// §4.3: every model class has a SID that lands in it, and odd spellings of a
// closed SID are overflow, never unregistered.
func TestWindowsClassifySID(t *testing.T) {
	cls := sidClasses{daemon: []string{tDaemonSID}, runner: []string{"S-1-5-21-1-2-3-2001"}, registered: []string{"S-1-5-21-1-2-3-3001"}}
	cases := map[string]string{
		"S-1-5-18": "root", "S-1-5-19": "root", "S-1-5-20": "root",
		tDaemonSID:            "daemon",
		"S-1-5-21-1-2-3-2001": "runner",
		"S-1-5-21-1-2-3-3001": "registered",
		tUserSID:              "unregistered",
		"S-1-5-32-544":        "unregistered", // a group SID is not a token user, but is not closed by name
		"S-1-5-80-0":          "unregistered", // another service's virtual account
		"S-1-0-0":             "overflow", "S-1-5-7": "overflow", "": "overflow",
		"s-1-5-18": "overflow", "S-1-5-018": "overflow", "S-1-05-18": "overflow", "S-1-5-+18": "overflow",
		"S-1-5-18 ": "overflow", "S-2-5-18": "overflow", "S-1-5": "overflow", "S-1-5-4294967296": "overflow",
		"S-1-4294967295-1": "unregistered", "S-1-4294967296-1": "overflow", // decimal authority stops at 2^32; above that Windows writes hex
		"S-1-281474976710656-1": "overflow", "S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16": "overflow",
		"S-1-5-80-1111111111-2222222222-3333333333-4111111111-0555555555": "overflow",
	}
	for sid, want := range cases {
		if got := classifySID(sid, cls); got != want {
			t.Errorf("classifySID(%q) = %q, want %q", sid, got, want)
		}
	}
}
