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

//go:build unix

package cilockd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"
)

func lookupUsername(uid string) string {
	if u, err := user.LookupId(uid); err == nil {
		return u.Username
	}
	return ""
}

// modeBits is everything about a mode that decides who can reach a file.
const modeBits = os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky

// checkOwned refuses fi unless uid owns it and its mode is exactly want.
// fi comes from Lstat for the two names cilockd owns, so a symlink there is
// never followed; only the base, which the OS made, is statted through
// (macOS's /var is itself a link).
func checkOwned(path string, fi os.FileInfo, uid int, want os.FileMode) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("owner socket: cannot read the owner of %s", path)
	}
	if int(st.Uid) != uid {
		return fmt.Errorf("owner socket: %s is owned by uid %d, not %d", path, st.Uid, uid)
	}
	if got := fi.Mode() & modeBits; got != want {
		return fmt.Errorf("owner socket: %s has mode %#o, want %#o", path, uint32(got), uint32(want))
	}
	return nil
}

func checkDir(path string, uid int, follow bool) error {
	stat := os.Lstat
	if follow {
		stat = os.Stat
	}
	fi, err := stat(path)
	if err != nil {
		return fmt.Errorf("owner socket: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("owner socket: %s is a symlink", path)
	}
	if !fi.IsDir() {
		return fmt.Errorf("owner socket: %s is not a directory", path)
	}
	return checkOwned(path, fi, uid, 0o700)
}

func checkSocket(path string, uid int) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("owner socket: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("owner socket: %s is a symlink", path)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("owner socket: %s is not a socket", path)
	}
	return checkOwned(path, fi, uid, 0o600)
}

// Verify refuses unless the whole path is what cilockd made: the base and
// cilockd's directory owned by uid with mode 0700, the socket a socket owned
// by uid with mode 0600, and no symlink at the directory or the socket. The
// daemon runs it after bind and the stdio relay before it sends anything.
func (s OwnerSocket) Verify(uid int) error {
	if err := checkDir(s.Base, uid, true); err != nil {
		return err
	}
	if err := checkDir(s.Dir, uid, false); err != nil {
		return err
	}
	return checkSocket(s.Path, uid)
}

// removeStale clears path only when it is a socket owned by uid that nobody
// answers on. Anything else at the path is a refusal that leaves it alone. A
// dead socket of ours with another mode is still stale: it is replaced.
func removeStale(path string, uid int) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("owner socket: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("owner socket: %s is a symlink", path)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("owner socket: %s exists and is not a socket", path)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != uid {
		return fmt.Errorf("owner socket: %s is owned by uid %d, not %d", path, ownerUIDOf(fi), uid)
	}
	c, derr := net.DialTimeout("unix", path, 2*time.Second)
	if derr == nil {
		_ = c.Close()
		return fmt.Errorf("owner socket: a cilockd is already serving %s", path)
	}
	if !errors.Is(derr, syscall.ECONNREFUSED) {
		return fmt.Errorf("owner socket: %s did not answer and was not refused, so it is not removed: %w", path, derr)
	}
	return os.Remove(path)
}

func ownerUIDOf(fi os.FileInfo) int64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int64(st.Uid)
	}
	return -1
}

// ListenOwner makes cilockd's directory when it is absent (0700), refuses one
// that is not exactly right, clears a stale socket of ours, binds, and
// narrows the socket to 0600 before verifying the result. Nothing under a
// base another uid owns is created.
func ListenOwner(ctx context.Context, s OwnerSocket, uid int) (*net.UnixListener, error) {
	if err := checkDir(s.Base, uid, true); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(s.Dir); errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(s.Dir, 0o700); err != nil {
			return nil, fmt.Errorf("owner socket: %w", err)
		}
		// The process umask may have narrowed the mode; it cannot have widened it.
		if err := os.Chmod(s.Dir, 0o700); err != nil { //nolint:gosec // a directory needs its search bit; 0700 is the point
			return nil, fmt.Errorf("owner socket: %w", err)
		}
	}
	if err := checkDir(s.Dir, uid, false); err != nil {
		return nil, err
	}
	// Clearing a stale socket and binding is one step: two daemons that both
	// saw ECONNREFUSED must not let the second remove the first's live socket.
	unlock, err := lockDir(s.Dir)
	if err != nil {
		return nil, fmt.Errorf("owner socket: %w", err)
	}
	defer unlock()
	if err := removeStale(s.Path, uid); err != nil {
		return nil, err
	}
	l, err := (&net.ListenConfig{}).Listen(ctx, "unix", s.Path)
	if err != nil {
		return nil, fmt.Errorf("owner socket: %w", err)
	}
	ul, ok := l.(*net.UnixListener)
	if !ok {
		_ = l.Close()
		return nil, fmt.Errorf("owner socket: a %T is not a Unix listener", l)
	}
	if err := os.Chmod(s.Path, 0o600); err != nil {
		_ = ul.Close()
		return nil, fmt.Errorf("owner socket: %w", err)
	}
	if err := s.Verify(uid); err != nil {
		_ = ul.Close()
		return nil, err
	}
	return ul, nil
}

// NewOwnerIdentity is the self-test of the owner socket: it checks the real
// path is what Verify demands, then binds a private socket beside it, dials
// it, and checks the kernel names this process's uid for the dialing end.
// Its result is recorded in state.json in the 0700 directory.
func NewOwnerIdentity(s OwnerSocket, uid int, log io.Writer) *Identity {
	return &Identity{run: func(ctx context.Context) error { return ownerSelfTest(ctx, s, uid) },
		statePath: filepath.Join(s.Dir, "state.json"), log: log}
}

func ownerSelfTest(ctx context.Context, s OwnerSocket, uid int) error {
	if err := s.Verify(uid); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// Shorter than mcp.sock, so it fits wherever the real socket did.
	path := filepath.Join(s.Dir, "st.sock")
	if err := removeStale(path, uid); err != nil {
		return err
	}
	l, err := (&net.ListenConfig{}).Listen(ctx, "unix", path)
	if err != nil {
		return err
	}
	defer func() { _ = l.Close() }()
	ul, ok := l.(*net.UnixListener)
	if !ok {
		return fmt.Errorf("owner socket self-test: a %T is not a Unix listener", l)
	}
	deadline, _ := ctx.Deadline()
	_ = ul.SetDeadline(deadline)
	client, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()
	srv, err := ul.AcceptUnix()
	if err != nil {
		return err
	}
	defer func() { _ = srv.Close() }()
	peer, err := peerCredOf(srv)
	if err != nil {
		return err
	}
	if int(peer.UID) != uid {
		return fmt.Errorf("owner socket self-test: the kernel named uid %d for a connection this process opened as uid %d", peer.UID, uid)
	}
	return nil
}

// ownerListener admits only the owner and hands the rest on with their
// caller, as identifyingListener does for TCP.
type ownerListener struct {
	net.Listener
	id    *Identity
	owner uint32
	log   io.Writer
	seq   atomic.Uint64
}

// OwnerListener wraps ln, a listener ListenOwner made, so that only a peer
// the kernel names as ownerUID is served. A refused connection is closed
// before any HTTP is read.
func OwnerListener(ln net.Listener, id *Identity, ownerUID int, log io.Writer) net.Listener {
	return &ownerListener{Listener: ln, id: id, owner: uint32(ownerUID), log: log} //nolint:gosec // an euid is never negative
}

func (l *ownerListener) Accept() (net.Conn, error) {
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
			_, _ = fmt.Fprintf(l.log, "cilockd: closed at accept: %s\n", reason)
		}
		_ = c.Close()
	}
}

func (l *ownerListener) admit(c net.Conn) (*Caller, string) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return nil, reasonLookupError
	}
	peer, perr := peerCredOf(uc)
	if perr == nil && peer.Cookie == 0 {
		peer.Cookie = l.seq.Add(1) // no kernel cookie on this OS: unique per connection, per daemon
	}
	return admitOwner(l.id.Passed(), peer, perr, l.owner, ownerPeerSource)
}
