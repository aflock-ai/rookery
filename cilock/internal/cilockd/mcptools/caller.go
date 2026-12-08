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

package mcptools

import (
	"context"
	"regexp"
	"strconv"
)

// Caller is the verified identity of the process at the far end of one MCP
// connection, as the kernel reported it to the listener (cilock-d.md §3.5,
// cilockd.md §3.1). It is OS-neutral: a POSIX host fills UID, Windows fills
// SID, never both. Every field is Observed by the transport; nothing here is
// read from the request body, which the caller writes.
type Caller struct {
	OS         string `json:"os"`
	UID        string `json:"uid,omitempty"`
	SID        string `json:"sid,omitempty"`
	Username   string `json:"username"`
	VerifiedBy string `json:"verified_by"`
	// Cookie is the kernel's connection cookie (idiag_cookie on Linux), as a
	// decimal string so a JSON reader with 53-bit numbers cannot round it.
	Cookie string `json:"connection_cookie"`
}

// Identity sources a transport may name. A source not listed here is not a
// verification this package knows how to trust, so a Caller naming it is
// treated as no caller at all.
const (
	VerifiedBySockDiag            = "sock_diag"
	VerifiedByGetExtendedTCPTable = "GetExtendedTcpTable"
	// VerifiedByPcblistN is the darwin source, net.inet.tcp.pcblist_n
	// (docs/design/cilockd/macos.md §2.1). Its cookie is so_gencnt.
	VerifiedByPcblistN = "pcblist_n"
	// VerifiedByPipeToken is the Windows owner-pipe source: the client's token,
	// read by impersonating the pipe client at identification level
	// (docs/design/planned/cilockd-windows-service.md). Its cookie is the
	// daemon's own per-connection number.
	VerifiedByPipeToken = "ImpersonateNamedPipeClient"
	// The owner-only Unix socket's sources (docs/design/planned/
	// cilockd-mcp-socket.md): the kernel's credential of the process that
	// connected, SO_PEERCRED on Linux, LOCAL_PEERCRED on macOS.
	VerifiedBySoPeer    = "so_peercred"
	VerifiedByLocalPeer = "local_peercred" //nolint:gosec // the name of a kernel credential source, not a credential
)

var knownSources = map[string]bool{
	VerifiedBySockDiag:            true,
	VerifiedByGetExtendedTCPTable: true,
	VerifiedByPcblistN:            true,
	VerifiedByPipeToken:           true,
	VerifiedBySoPeer:              true,
	VerifiedByLocalPeer:           true,
}

var sidPattern = regexp.MustCompile(`^S-1(-[0-9]+){2,15}$`)

// valid reports whether every dimension the daemon answers on is present and
// well formed. A partial identity is never served (repo CLAUDE.md, FAIL_OPEN).
func (c Caller) valid() bool {
	// Username is display only and may be empty: a uid with no account
	// entry resolves no name, and identity never rests on it.
	if c.OS == "" || !knownSources[c.VerifiedBy] {
		return false
	}
	if cookie, err := strconv.ParseUint(c.Cookie, 10, 64); err != nil || cookie == 0 || cookie == ^uint64(0) {
		return false
	}
	switch {
	case c.UID != "" && c.SID == "":
		_, err := strconv.ParseUint(c.UID, 10, 32)
		return err == nil
	case c.SID != "" && c.UID == "":
		return sidPattern.MatchString(c.SID)
	default:
		return false
	}
}

// NoAccountName is what a caller with no account name is shown as.
const NoAccountName = "(no account name)"

// DisplayName is the caller's account name, or NoAccountName when the uid or
// SID resolved none. It is for people to read, never to key data on.
func (c Caller) DisplayName() string {
	if c.Username == "" {
		return NoAccountName
	}
	return c.Username
}

// Key is the principal this caller's data is filed under: "uid:<n>" or
// "sid:<S-1-...>". Two callers with different keys never share an answer.
func (c Caller) Key() string {
	if c.SID != "" {
		return "sid:" + c.SID
	}
	return "uid:" + c.UID
}

type callerKey struct{}

// WithCaller attaches the transport's verified caller to ctx. The transport
// (phase1-pr-plan.md P06) is the only intended writer.
func WithCaller(ctx context.Context, c Caller) context.Context {
	return context.WithValue(ctx, callerKey{}, c)
}

// CallerFrom returns the caller on ctx, and false when there is none or it is
// incomplete. Callers of this function refuse on false; there is no default.
func CallerFrom(ctx context.Context) (Caller, bool) {
	c, ok := ctx.Value(callerKey{}).(Caller)
	if !ok || !c.valid() {
		return Caller{}, false
	}
	return c, true
}
