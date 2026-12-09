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

// jade:ring local

package cilockd

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
)

// shortBase is a 0700 directory with a path short enough for sun_path, which
// t.TempDir (it carries the test's name) is not.
func shortBase(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "ocs")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

func sockAt(base string) OwnerSocket {
	dir := filepath.Join(base, "cilockd")
	return OwnerSocket{Base: base, Dir: dir, Path: filepath.Join(dir, "mcp.sock")}
}

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestResolveOwnerSocket(t *testing.T) {
	cases := []struct {
		name string
		goos string
		env  map[string]string
		uid  int
		want string // the path; "" means a refusal naming err
		err  string
	}{
		{"linux xdg", "linux", map[string]string{"XDG_RUNTIME_DIR": "/run/user/1000"}, 1000, "/run/user/1000/cilockd/mcp.sock", ""},
		{"linux xdg unset falls back to the uid's run dir", "linux", nil, 1234, "/run/user/1234/cilockd/mcp.sock", ""},
		{"linux relative xdg refused", "linux", map[string]string{"XDG_RUNTIME_DIR": "run/user"}, 1000, "", "absolute"},
		{"darwin tmpdir", "darwin", map[string]string{"TMPDIR": "/var/folders/ab/cd/T/"}, 501, "/var/folders/ab/cd/T/cilockd/mcp.sock", ""},
		{"darwin without tmpdir refused, never /tmp", "darwin", nil, 501, "", "TMPDIR"},
		{"relative tmpdir refused", "darwin", map[string]string{"TMPDIR": "T"}, 501, "", "absolute"},
		{"too long for sun_path refused", "linux", map[string]string{"XDG_RUNTIME_DIR": "/" + strings.Repeat("a", 95)}, 1000, "", "sun_path"},
		{"windows has no unix socket", "windows", nil, 0, "", "does not exist on this OS"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, err := ResolveOwnerSocket(c.goos, env(c.env), c.uid)
			if c.want == "" {
				if err == nil || !strings.Contains(err.Error(), c.err) {
					t.Fatalf("err %v, want one naming %q", err, c.err)
				}
				return
			}
			if err != nil || s.Path != c.want || filepath.Dir(s.Path) != s.Dir || filepath.Dir(s.Dir) != s.Base {
				t.Fatalf("got %+v, %v; want path %s", s, err, c.want)
			}
		})
	}
}

func TestListenOwnerCreatesTheSocketOwnerOnly(t *testing.T) {
	s := sockAt(shortBase(t))
	ln, err := ListenOwner(context.Background(), s, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	di, _ := os.Lstat(s.Dir)
	si, _ := os.Lstat(s.Path)
	if di.Mode().Perm() != 0o700 || si.Mode().Perm() != 0o600 || si.Mode()&os.ModeSocket == 0 {
		t.Fatalf("dir %v socket %v, want 0700 and a 0600 socket", di.Mode(), si.Mode())
	}
	if err := s.Verify(os.Getuid()); err != nil {
		t.Fatalf("a socket cilockd just made fails its own check: %v", err)
	}
	_ = ln.Close()
	if _, err := os.Lstat(s.Path); !os.IsNotExist(err) {
		t.Fatalf("closing the listener left the socket behind: %v", err)
	}
}

// A wrong owner or mode is refused, by the daemon at start and by the client
// before it sends a token: both run Verify.
func TestVerifyRefusesWrongOwnerAndMode(t *testing.T) {
	uid := os.Getuid()
	mk := func(t *testing.T) OwnerSocket {
		s := sockAt(shortBase(t))
		ln, err := ListenOwner(context.Background(), s, uid)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		return s
	}
	t.Run("owned by another uid", func(t *testing.T) {
		s := mk(t)
		if err := s.Verify(uid + 1); err == nil || !strings.Contains(err.Error(), "owned by uid") {
			t.Fatalf("err %v, want a wrong-owner refusal", err)
		}
	})
	for _, c := range []struct {
		name string
		path func(OwnerSocket) string
		mode os.FileMode
	}{
		{"socket 0660", func(s OwnerSocket) string { return s.Path }, 0o660},
		{"socket 0700", func(s OwnerSocket) string { return s.Path }, 0o700},
		{"socket 0666", func(s OwnerSocket) string { return s.Path }, 0o666},
		{"dir 0755", func(s OwnerSocket) string { return s.Dir }, 0o755},
		{"dir 0710", func(s OwnerSocket) string { return s.Dir }, 0o710},
		{"base 0755", func(s OwnerSocket) string { return s.Base }, 0o755},
		{"dir sticky", func(s OwnerSocket) string { return s.Dir }, 0o700 | os.ModeSticky},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := mk(t)
			if err := os.Chmod(c.path(s), c.mode); err != nil {
				t.Fatal(err)
			}
			if err := s.Verify(uid); err == nil || !strings.Contains(err.Error(), "mode") {
				t.Fatalf("err %v, want a mode refusal", err)
			}
		})
	}
}

func TestOwnerSocketRefusesSymlinksAndNonSockets(t *testing.T) {
	uid := os.Getuid()
	t.Run("symlinked directory", func(t *testing.T) {
		base := shortBase(t)
		real := filepath.Join(base, "elsewhere")
		if err := os.Mkdir(real, 0o700); err != nil {
			t.Fatal(err)
		}
		s := sockAt(base)
		if err := os.Symlink(real, s.Dir); err != nil {
			t.Fatal(err)
		}
		if _, err := ListenOwner(context.Background(), s, uid); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("err %v, want a symlink refusal", err)
		}
		if err := s.Verify(uid); err == nil {
			t.Fatal("Verify followed a symlinked directory")
		}
	})
	t.Run("symlinked socket", func(t *testing.T) {
		s := sockAt(shortBase(t))
		ln, err := ListenOwner(context.Background(), s, uid)
		if err != nil {
			t.Fatal(err)
		}
		ln.SetUnlinkOnClose(false)
		_ = ln.Close()
		target := filepath.Join(s.Dir, "other")
		if err := os.Rename(s.Path, target); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, s.Path); err != nil {
			t.Fatal(err)
		}
		if err := s.Verify(uid); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("Verify err %v, want a symlink refusal", err)
		}
		if _, err := ListenOwner(context.Background(), s, uid); err == nil {
			t.Fatal("ListenOwner replaced a symlink")
		}
		if _, err := os.Lstat(target); err != nil {
			t.Fatalf("the symlink's target was touched: %v", err)
		}
	})
	t.Run("a regular file is never removed", func(t *testing.T) {
		s := sockAt(shortBase(t))
		if err := os.Mkdir(s.Dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(s.Path, []byte("mine"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ListenOwner(context.Background(), s, uid); err == nil || !strings.Contains(err.Error(), "not a socket") {
			t.Fatalf("err %v, want a not-a-socket refusal", err)
		}
		if b, _ := os.ReadFile(s.Path); string(b) != "mine" {
			t.Fatal("the file at the socket path was removed or changed")
		}
	})
	t.Run("an existing directory with the wrong mode is not repaired", func(t *testing.T) {
		s := sockAt(shortBase(t))
		if err := os.Mkdir(s.Dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(s.Dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := ListenOwner(context.Background(), s, uid); err == nil {
			t.Fatal("started in a directory others can enter")
		}
		if fi, _ := os.Lstat(s.Dir); fi.Mode().Perm() != 0o755 {
			t.Fatalf("the daemon changed a directory it did not create: %v", fi.Mode())
		}
	})
	t.Run("a base owned by someone else", func(t *testing.T) {
		s := sockAt(shortBase(t))
		if _, err := ListenOwner(context.Background(), s, uid+1); err == nil || !strings.Contains(err.Error(), "owned by uid") {
			t.Fatalf("err %v, want a wrong-owner refusal before anything is created", err)
		}
		if _, err := os.Lstat(s.Dir); !os.IsNotExist(err) {
			t.Fatal("created a directory under a base it does not own")
		}
	})
}

func TestStaleSocketIsRemovedOnlyWhenOursAndDead(t *testing.T) {
	uid := os.Getuid()
	t.Run("dead and ours: replaced", func(t *testing.T) {
		s := sockAt(shortBase(t))
		old, err := ListenOwner(context.Background(), s, uid)
		if err != nil {
			t.Fatal(err)
		}
		old.SetUnlinkOnClose(false) // a crashed daemon leaves its socket
		_ = old.Close()
		ln, err := ListenOwner(context.Background(), s, uid)
		if err != nil {
			t.Fatalf("a dead socket of ours was not replaced: %v", err)
		}
		_ = ln.Close()
	})
	t.Run("live: refused and still serving", func(t *testing.T) {
		s := sockAt(shortBase(t))
		first, err := ListenOwner(context.Background(), s, uid)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = first.Close() }()
		go func() {
			for {
				c, err := first.Accept()
				if err != nil {
					return
				}
				_ = c.Close()
			}
		}()
		if _, err := ListenOwner(context.Background(), s, uid); err == nil || !strings.Contains(err.Error(), "already serving") {
			t.Fatalf("err %v, want an already-serving refusal", err)
		}
		c, err := net.Dial("unix", s.Path)
		if err != nil {
			t.Fatalf("the first daemon's socket was removed by the second: %v", err)
		}
		_ = c.Close()
	})
	t.Run("not ours: never removed", func(t *testing.T) {
		s := sockAt(shortBase(t))
		old, err := ListenOwner(context.Background(), s, uid)
		if err != nil {
			t.Fatal(err)
		}
		old.SetUnlinkOnClose(false)
		_ = old.Close()
		if err := removeStale(s.Path, uid+1); err == nil || !strings.Contains(err.Error(), "owned by uid") {
			t.Fatalf("err %v, want a wrong-owner refusal", err)
		}
		if _, err := os.Lstat(s.Path); err != nil {
			t.Fatalf("a socket another uid owns was removed: %v", err)
		}
	})
}

func TestAdmitOwner(t *testing.T) {
	const owner = 1000
	cases := []struct {
		name   string
		passed bool
		peer   ownerPeer
		err    error
		caller bool
		reason string
	}{
		{"the owner is admitted with a caller", true, ownerPeer{UID: owner, Cookie: 77}, nil, true, ""},
		{"another uid is closed", true, ownerPeer{UID: 1001, Cookie: 77}, nil, false, reasonNotOwner},
		{"root is closed", true, ownerPeer{UID: 0, Cookie: 77}, nil, false, reasonNotOwner},
		{"the overflow uid is closed", true, ownerPeer{UID: 65534, Cookie: 77}, nil, false, reasonNotOwner},
		{"an unreadable credential is closed", true, ownerPeer{}, errors.New("EINVAL"), false, reasonLookupError},
		{"a failed self-test admits the owner with no caller", false, ownerPeer{UID: owner}, nil, false, ""},
		{"a failed self-test still closes another uid", false, ownerPeer{UID: 1001}, nil, false, reasonNotOwner},
		{"a failed self-test serves status when the credential is unreadable", false, ownerPeer{}, errors.New("EINVAL"), false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			caller, reason := admitOwner(c.passed, c.peer, c.err, owner, mcptools.VerifiedBySoPeer)
			if reason != c.reason || (caller != nil) != c.caller {
				t.Fatalf("caller %v reason %q, want caller %v reason %q", caller, reason, c.caller, c.reason)
			}
			if caller != nil && (caller.UID != "1000" || caller.VerifiedBy != mcptools.VerifiedBySoPeer || caller.Cookie != "77") {
				t.Fatalf("caller %+v", caller)
			}
		})
	}
}
