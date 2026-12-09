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
	"fmt"
	"path/filepath"
	"runtime"
	"strconv"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
)

// The owner-only socket (docs/design/planned/cilockd-mcp-socket.md): a
// per-user cilockd serves MCP on a Unix socket only its owner can reach, so
// the agent's token never crosses a port another local user can bind.

const (
	ownerSocketDirName  = "cilockd"
	ownerSocketFileName = "mcp.sock"
	// ownerSocketMaxPath leaves headroom under sun_path (104 on macOS, 108 on
	// Linux), so a bind never silently truncates the name.
	ownerSocketMaxPath = 100

	reasonNotOwner = "not-owner"

	goosLinux = "linux"
)

var errOwnerSocketUnsupported = errors.New("a Unix owner-only MCP socket does not exist on this OS; on Windows cilockd is a service on an owner-only named pipe (install it once with `cilock daemon install`, one administrator prompt), and it never falls back to loopback TCP")

// OwnerSocket is where one owner's MCP socket lives: Base is the per-user
// runtime directory the OS made, Dir is cilockd's own 0700 directory in it,
// Path is the socket in Dir.
type OwnerSocket struct{ Base, Dir, Path string }

// ResolveOwnerSocket names the owner's socket from goos, the environment and
// the uid. There is no fallback to a shared directory: with no per-user
// runtime directory it refuses, so the socket is never placed where another
// user can create the path first.
func ResolveOwnerSocket(goos string, getenv func(string) string, uid int) (OwnerSocket, error) {
	var base string
	switch goos {
	case goosLinux:
		base = getenv("XDG_RUNTIME_DIR")
		if base == "" {
			base = "/run/user/" + strconv.Itoa(uid)
		}
	case "darwin":
		base = getenv("TMPDIR")
		if base == "" {
			return OwnerSocket{}, errors.New("owner socket: TMPDIR is not set, so there is no per-user directory to put the MCP socket in; set it, or serve loopback TCP with --listen")
		}
	default:
		return OwnerSocket{}, fmt.Errorf("owner socket: %w (%s)", errOwnerSocketUnsupported, goos)
	}
	if !filepath.IsAbs(base) {
		return OwnerSocket{}, fmt.Errorf("owner socket: the runtime directory %q is not an absolute path", base)
	}
	base = filepath.Clean(base)
	s := OwnerSocket{Base: base, Dir: filepath.Join(base, ownerSocketDirName)}
	s.Path = filepath.Join(s.Dir, ownerSocketFileName)
	if len(s.Path) > ownerSocketMaxPath {
		return OwnerSocket{}, fmt.Errorf("owner socket: %s is %d bytes, over the %d a sun_path can hold; use a shorter runtime directory", s.Path, len(s.Path), ownerSocketMaxPath)
	}
	return s, nil
}

// DefaultOwnerSocket is ResolveOwnerSocket for this process.
func DefaultOwnerSocket(getenv func(string) string, uid int) (OwnerSocket, error) {
	return ResolveOwnerSocket(runtime.GOOS, getenv, uid)
}

// ownerPeer is what the kernel says about the far end of an owner-socket
// connection. Cookie is the kernel's socket cookie where there is one, else 0.
type ownerPeer struct {
	UID    uint32
	PID    int32
	Cookie uint64
}

// admitOwner is the accept decision of the owner-only socket: only the
// daemon's own uid is admitted, so the socket's mode and the uid check say
// the same thing twice. A failed self-test admits no caller (the TCP
// listener's ACC-2), and the handler then serves only the failed status reply.
// An unreadable credential closes, except under a failed self-test.
func admitOwner(selfTestPassed bool, peer ownerPeer, perr error, owner uint32, source string) (*mcptools.Caller, string) {
	if !selfTestPassed {
		// The credential may be what failed, so an unreadable one is served
		// the status reply; one that reads and is not the owner's is closed.
		if perr == nil && peer.UID != owner {
			return nil, reasonNotOwner
		}
		return nil, ""
	}
	if perr != nil {
		return nil, reasonLookupError
	}
	if peer.UID != owner {
		return nil, reasonNotOwner
	}
	uid := strconv.FormatUint(uint64(peer.UID), 10)
	return &mcptools.Caller{OS: runtime.GOOS, UID: uid, Username: lookupUsername(uid), VerifiedBy: source,
		Cookie: strconv.FormatUint(peer.Cookie, 10)}, ""
}
