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
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The wire format between the daemon and cilockd-peer, the SYSTEM service that
// holds SeDebugPrivilege on Windows (docs/design/cilockd/windows.md §1.6
// decision 1, option B; §3 W06). It has no build tag so the parsing runs, and
// is tested, on every OS. Both directions are fixed-size, so neither side ever
// sizes a buffer from a number the other side sent.
//
// Request, 12 bytes: the daemon's accepted connection as the daemon sees it.
//
//	[0:4] local IPv4  [4:8] remote IPv4  [8:10] local port  [10:12] remote port
//
// Ports are big-endian. There is no pid, SID or length: the service reads the
// connection table itself, so the daemon can name a connection but never a
// process.
//
// Reply, 512 bytes. A refusal carries only its audit code; an identity
// carries no reason. Every byte past a field's own length is zero.
//
//	[0] version 1  [1] status 0 identity, 1 refusal  [2] flags, bit 0 elevated
//	[3] SID length  [4] reason length  [5] cookie length  [6:8] username length
//	[8:40] reason  [40:224] SID  [224:288] cookie  [288:512] username
const (
	peerRequestLen = 12
	peerReplyLen   = 512

	peerReplyVersion = 1
	peerStatusOK     = 0
	peerStatusRefuse = 1
	peerFlagElevated = 1

	peerReasonOff, peerReasonMax = 8, 32
	peerSIDOff, peerSIDMax       = 40, 184
	peerCookieOff, peerCookieMax = 224, 64
	peerUserOff, peerUserMax     = 288, 224

	// peerVerifiedByWindows is Caller.VerifiedBy for every Windows answer
	// (windows.md §2). The decoder sets it; it is not on the wire.
	peerVerifiedByWindows = "GetExtendedTcpTable+OpenProcessToken"

	// reasonPeerIdentityUnreadable: the resolver read a token whose SID or
	// cookie this format cannot carry exactly (windows.md §2, §4.4 readError).
	reasonPeerIdentityUnreadable = "peer-identity-unreadable"
)

var (
	// A SID in ConvertSidToStringSid form: revision 1, an identifier
	// authority, and 1 to 15 sub-authorities (SID_MAX_SUB_AUTHORITIES).
	sidPattern    = regexp.MustCompile(`^S-1-[0-9]{1,15}(-[0-9]{1,10}){1,15}$`)
	cookiePattern = regexp.MustCompile(`^[1-9][0-9]{0,9}@[0-9]{1,20}$`)
	reasonPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
)

// encodePeerRequest refuses anything but two IPv4 loopback ends with real
// ports. A v4-mapped address is refused rather than unmapped: the daemon's
// listener is tcp4 (listen.go), so its own ends are never v4-mapped.
func encodePeerRequest(local, remote netip.AddrPort) ([]byte, error) {
	if err := checkPeerEnd(local); err != nil {
		return nil, err
	}
	if err := checkPeerEnd(remote); err != nil {
		return nil, err
	}
	b := make([]byte, peerRequestLen)
	l, r := local.Addr().As4(), remote.Addr().As4()
	copy(b[0:4], l[:])
	copy(b[4:8], r[:])
	binary.BigEndian.PutUint16(b[8:10], local.Port())
	binary.BigEndian.PutUint16(b[10:12], remote.Port())
	return b, nil
}

func decodePeerRequest(b []byte) (local, remote netip.AddrPort, err error) {
	if len(b) != peerRequestLen {
		return local, remote, fmt.Errorf("cilockd-peer: request is %d bytes, want %d", len(b), peerRequestLen)
	}
	local = netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[0:4])), binary.BigEndian.Uint16(b[8:10]))
	remote = netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[4:8])), binary.BigEndian.Uint16(b[10:12]))
	if err := checkPeerEnd(local); err != nil {
		return netip.AddrPort{}, netip.AddrPort{}, err
	}
	if err := checkPeerEnd(remote); err != nil {
		return netip.AddrPort{}, netip.AddrPort{}, err
	}
	return local, remote, nil
}

func checkPeerEnd(ap netip.AddrPort) error {
	if !ap.Addr().Is4() || !ap.Addr().IsLoopback() || ap.Port() == 0 {
		return fmt.Errorf("cilockd-peer: %s is not an IPv4 loopback end", ap)
	}
	return nil
}

// encodePeerReply is the service side. A non-nil err is sent as its audit
// code only; the detail stays in the service's log. An identity this format
// cannot carry exactly becomes a refusal, never a truncated SID.
func encodePeerReply(c Caller, elevated bool, err error) []byte {
	if err == nil && (!validSID(c.UID) || !cookiePattern.MatchString(c.Cookie)) {
		err = peerErr(reasonPeerIdentityUnreadable, "unusable SID or cookie")
	}
	b := make([]byte, peerReplyLen)
	b[0] = peerReplyVersion
	if err != nil {
		reason := reasonLookupError
		var pe *PeerError
		if errors.As(err, &pe) && reasonPattern.MatchString(pe.Reason) {
			reason = pe.Reason
		}
		b[1] = peerStatusRefuse
		b[4] = putField(b[peerReasonOff:peerReasonOff+peerReasonMax], reason)
		return b
	}
	if elevated {
		b[2] = peerFlagElevated
	}
	b[3] = putField(b[peerSIDOff:peerSIDOff+peerSIDMax], c.UID)
	b[5] = putField(b[peerCookieOff:peerCookieOff+peerCookieMax], c.Cookie)
	if validDisplayName(c.Username) {
		// The slot is 224 bytes, so the big-endian length's high byte is 0.
		b[7] = putField(b[peerUserOff:peerUserOff+peerUserMax], c.Username)
	}
	return b
}

// putField copies s into slot and returns how many bytes it copied. Every
// slot is at most 224 bytes, so the count fits a byte without a conversion.
func putField(slot []byte, s string) byte {
	var n byte
	for int(n) < len(slot) && int(n) < len(s) {
		slot[n] = s[n]
		n++
	}
	return n
}

// peerFields is a reply split into its fields, before any status rule.
type peerFields struct {
	status, flags            byte
	reason, sid, cookie, usr string
}

// decodePeerReply is the daemon side, and the reply is untrusted input: a
// reply that is not exactly what encodePeerReply could have produced is a
// lookup error, never a partial Caller.
func decodePeerReply(b []byte) (Caller, bool, error) {
	f, why := splitPeerReply(b)
	switch {
	case why != "":
	case f.status == peerStatusRefuse && f.flags == 0 && f.sid == "" && f.cookie == "" && f.usr == "" &&
		reasonPattern.MatchString(f.reason):
		return Caller{}, false, peerErr(f.reason, "cilockd-peer refused")
	case f.status == peerStatusOK && f.flags&^peerFlagElevated == 0 && f.reason == "" && validSID(f.sid) &&
		cookiePattern.MatchString(f.cookie) && (f.usr == "" || validDisplayName(f.usr)):
		return Caller{OS: goosWindows, UID: f.sid, Username: f.usr, VerifiedBy: peerVerifiedByWindows, Cookie: f.cookie},
			f.flags == peerFlagElevated, nil
	default:
		why = "status " + strconv.Itoa(int(f.status)) + " with fields it cannot carry"
	}
	return Caller{}, false, peerErr(reasonLookupError, "malformed cilockd-peer reply: %s", why)
}

// splitPeerReply checks the length, version, every field length and every
// padding byte, and returns why when one is wrong.
func splitPeerReply(b []byte) (peerFields, string) {
	if len(b) != peerReplyLen {
		return peerFields{}, "length " + strconv.Itoa(len(b))
	}
	if b[0] != peerReplyVersion {
		return peerFields{}, "version"
	}
	f := peerFields{status: b[1], flags: b[2]}
	var ok [4]bool
	f.reason, ok[0] = peerField(b, peerReasonOff, peerReasonMax, int(b[4]))
	f.sid, ok[1] = peerField(b, peerSIDOff, peerSIDMax, int(b[3]))
	f.cookie, ok[2] = peerField(b, peerCookieOff, peerCookieMax, int(b[5]))
	f.usr, ok[3] = peerField(b, peerUserOff, peerUserMax, int(binary.BigEndian.Uint16(b[6:8])))
	if ok != [4]bool{true, true, true, true} {
		return peerFields{}, "field length or padding"
	}
	return f, ""
}

// peerField returns b[off:off+n] and whether n fits in max and every byte
// after it in the field is zero.
func peerField(b []byte, off, maxLen, n int) (string, bool) {
	if n > maxLen {
		return "", false
	}
	for _, x := range b[off+n : off+maxLen] {
		if x != 0 {
			return "", false
		}
	}
	return string(b[off : off+n]), true
}

func validSID(s string) bool {
	if len(s) > peerSIDMax || !sidPattern.MatchString(s) {
		return false
	}
	for _, sub := range strings.Split(s, "-")[2:] {
		if _, err := strconv.ParseUint(sub, 10, 32); err != nil {
			return false
		}
	}
	return true
}

// validDisplayName admits what LookupAccountSid can return for display. It
// is never compared (windows.md §2), but it reaches logs and JSON, so a
// control character drops the name rather than carrying it.
func validDisplayName(s string) bool {
	if s == "" || len(s) > peerUserMax || !utf8.ValidString(s) {
		return false
	}
	return strings.IndexFunc(s, unicode.IsControl) < 0
}
