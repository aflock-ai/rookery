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
	"bytes"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

var (
	daemonEnd = netip.MustParseAddrPort("127.0.0.1:7717")
	clientEnd = netip.MustParseAddrPort("127.0.0.1:50123")
	userA     = Caller{OS: "windows", UID: "S-1-5-21-1004336348-1177238915-682003330-1001",
		Username: `RUNNER\cilockd-rt-a`, VerifiedBy: peerVerifiedByWindows, Cookie: "4242@133400000000000000"}
)

func TestPeerRequestRoundTrip(t *testing.T) {
	b, err := encodePeerRequest(daemonEnd, clientEnd)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != peerRequestLen {
		t.Fatalf("request is %d bytes, want %d", len(b), peerRequestLen)
	}
	l, r, err := decodePeerRequest(b)
	if err != nil || l != daemonEnd || r != clientEnd {
		t.Fatalf("decode = %s %s %v", l, r, err)
	}
}

// The request names a tuple and nothing else: no pid, no SID, no length
// field an attacker can stretch. Every other shape is refused.
func TestPeerRequestRefusesEveryOtherShape(t *testing.T) {
	good, _ := encodePeerRequest(daemonEnd, clientEnd)
	cases := map[string][]byte{
		"empty":       nil,
		"short":       good[:peerRequestLen-1],
		"long":        append(append([]byte{}, good...), 0),
		"with a pid":  append(append([]byte{}, good...), 0x10, 0x27, 0, 0),
		"zero port":   withBytes(good, 8, 0, 0),
		"other port":  withBytes(good, 10, 0, 0),
		"public addr": withBytes(good, 0, 8, 8, 8, 8),
		"any addr":    withBytes(good, 4, 0, 0, 0, 0),
	}
	for name, b := range cases {
		if _, _, err := decodePeerRequest(b); err == nil {
			t.Errorf("%s: decoded %x, want a refusal", name, b)
		}
	}
	for _, ap := range []netip.AddrPort{
		netip.MustParseAddrPort("[::1]:7717"),
		netip.MustParseAddrPort("[::ffff:127.0.0.1]:7717"),
		netip.MustParseAddrPort("10.0.0.1:7717"),
		netip.MustParseAddrPort("127.0.0.1:0"),
	} {
		if _, err := encodePeerRequest(ap, clientEnd); err == nil {
			t.Errorf("encoded a request for %s", ap)
		}
	}
}

func TestPeerReplyRoundTrip(t *testing.T) {
	for _, elevated := range []bool{false, true} {
		b := encodePeerReply(userA, elevated, nil)
		if len(b) != peerReplyLen {
			t.Fatalf("reply is %d bytes, want %d", len(b), peerReplyLen)
		}
		c, e, err := decodePeerReply(b)
		if err != nil || c != userA || e != elevated {
			t.Fatalf("decode = %+v %v %v, want %+v %v", c, e, err, userA, elevated)
		}
	}
	noName := userA
	noName.Username = ""
	if c, _, err := decodePeerReply(encodePeerReply(noName, false, nil)); err != nil || c != noName {
		t.Fatalf("an unresolved name is not an error: %+v %v", c, err)
	}
}

// A refusal carries its audit code and never an identity.
func TestPeerReplyRefusalCarriesReasonOnly(t *testing.T) {
	b := encodePeerReply(userA, true, peerErr("peer-owner-exited", "pid 4242"))
	c, e, err := decodePeerReply(b)
	var pe *PeerError
	if !errors.As(err, &pe) || pe.Reason != "peer-owner-exited" {
		t.Fatalf("err = %v, want PeerError peer-owner-exited", err)
	}
	if c != (Caller{}) || e {
		t.Fatalf("a refusal returned identity %+v elevated=%v", c, e)
	}
	if bytes.Contains(b, []byte(userA.UID)) || bytes.Contains(b, []byte("pid 4242")) {
		t.Fatal("a refusal put the SID or the detail on the wire")
	}
	if _, _, err := decodePeerReply(encodePeerReply(Caller{}, false, errors.New("plain"))); !isReason(err, reasonLookupError) {
		t.Fatalf("a plain error = %v, want %s", err, reasonLookupError)
	}
}

// The resolver never emits an identity it would refuse to read back: an
// unusable SID becomes a refusal on the service side.
func TestPeerReplyEncodeRefusesBadIdentity(t *testing.T) {
	for _, sid := range []string{"", "S-1", "S-1-5", "s-1-5-18", "S-1-5-18 ", "S-1-5-x", "S-2-5-18", "S-1-5-4294967296",
		"S-1-5-" + strings.Repeat("1-", 15) + "1"} {
		c := userA
		c.UID = sid
		if _, _, err := decodePeerReply(encodePeerReply(c, false, nil)); !isReason(err, reasonPeerIdentityUnreadable) {
			t.Errorf("SID %q: err = %v, want %s", sid, err, reasonPeerIdentityUnreadable)
		}
	}
	c := userA
	c.Cookie = "4242"
	if _, _, err := decodePeerReply(encodePeerReply(c, false, nil)); !isReason(err, reasonPeerIdentityUnreadable) {
		t.Errorf("cookie without a bind time: err = %v", err)
	}
	c = userA
	c.Username = "a\nb"
	if got, _, err := decodePeerReply(encodePeerReply(c, false, nil)); err != nil || got.Username != "" {
		t.Errorf("a control character in a display name is dropped, not served: %+v %v", got, err)
	}
}

// The reply is untrusted input to the daemon: every byte outside a field's
// own length must be zero, every length must fit, and a status it does not
// know is a refusal.
func TestPeerReplyDecodeIsStrict(t *testing.T) {
	good := encodePeerReply(userA, false, nil)
	cases := map[string][]byte{
		"short":           good[:peerReplyLen-1],
		"long":            append(append([]byte{}, good...), 0),
		"version":         withBytes(good, 0, 2),
		"status":          withBytes(good, 1, 7),
		"flags":           withBytes(good, 2, 2),
		"sid too long":    withBytes(good, 3, peerSIDMax+1),
		"user too long":   withBytes(good, 6, 0xff, 0xff),
		"trailing in sid": withBytes(good, peerSIDOff+len(userA.UID), 'X'),
		"trailing in pad": withBytes(good, peerReplyLen-1, 1),
		"sid swapped":     withBytes(good, peerSIDOff, 's'),
		"no sid":          withBytes(good, 3, 0),
	}
	for name, b := range cases {
		c, _, err := decodePeerReply(b)
		if err == nil || c != (Caller{}) {
			t.Errorf("%s: decoded %+v, want a refusal", name, c)
		}
	}
	refusal := encodePeerReply(Caller{}, false, peerErr(reasonLookupError, ""))
	for name, b := range map[string][]byte{
		"reason charset":      withBytes(refusal, peerReasonOff, 'X'),
		"identity on refusal": withBytes(refusal, 3, 1),
		"elevated on refusal": withBytes(refusal, 2, 1),
		"empty reason":        withBytes(refusal, 4, 0),
		"reason too long":     withBytes(refusal, 4, peerReasonMax+1),
	} {
		if _, _, err := decodePeerReply(b); err == nil || !strings.Contains(err.Error(), "malformed") {
			t.Errorf("%s: err = %v, want a malformed-reply refusal", name, err)
		}
	}
}

func isReason(err error, reason string) bool {
	var pe *PeerError
	return errors.As(err, &pe) && pe.Reason == reason
}

func withBytes(b []byte, at int, v ...byte) []byte {
	out := append([]byte{}, b...)
	copy(out[at:], v)
	return out
}
