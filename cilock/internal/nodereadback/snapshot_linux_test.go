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

//go:build linux

// jade:ring local

package nodereadback

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestSnapshotOfThisProcessParses(t *testing.T) {
	f, err := Snapshot(os.Getpid())
	require.NoError(t, err)
	require.NoError(t, errors.Join(f.StatusErr, f.CgroupErr, f.MountinfoErr, f.NetDevErr, f.HostMountinfoErr))
	require.Len(t, f.DeniedReal, len(nodeevidence.RequiredDeniedPaths))
	for i, d := range f.DeniedReal {
		require.Equal(t, nodeevidence.RequiredDeniedPaths[i], d.Path)
		require.True(t, cleanAbs(d.Real), d.Real)
	}
	st, err := ParseStatus(f.Status)
	require.NoError(t, err)
	require.Equal(t, uint64(os.Getuid()), st.UID[0]) // #nosec G115 -- a uid is non-negative
	_, err = ParseMountinfo(f.Mountinfo)
	require.NoError(t, err)
	_, err = ParseNetDev(f.NetDev)
	require.NoError(t, err)
}

func TestSnapshotRefusesPIDOneAndAMissingProcess(t *testing.T) {
	_, err := Snapshot(1)
	require.Error(t, err)
	_, err = Snapshot(1 << 30)
	require.Error(t, err)
}

// resolve is the kernel's answer, so it must agree with os.Stat on every
// path: where Stat succeeds the path exists and Real is where it leads;
// where Stat fails with ENOENT, ENOTDIR or ELOOP it leads nowhere. Each
// shape a lexical walk got wrong is here (rounds 2 and 3 of #13932).
func TestResolveIsWhatTheKernelResolves(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	at := func(p string) string { return filepath.Join(root, p) }
	require.NoError(t, os.MkdirAll(at("run/user"), 0o755))
	require.NoError(t, os.Mkdir(at("var"), 0o755))
	require.NoError(t, os.WriteFile(at("run/regular"), nil, 0o600))
	require.NoError(t, os.WriteFile(at("run/target.sock"), nil, 0o600))
	for link, target := range map[string]string{
		"var/run":                 "../run", // relative, as on a distro
		"run/abs":                 at("run/user"),
		"run/dangling.sock":       "/nonexistent/x.sock",
		"run/loop-a":              "loop-b",
		"run/loop-b":              "loop-a",
		"run/through-file.sock":   "regular/../target.sock",
		"run/through-absent.sock": "absent/../target.sock",
		"run/file-slash.sock":     "regular/",
	} {
		require.NoError(t, os.Symlink(target, at(link)))
	}
	for p, want := range map[string]nodeevidence.DeniedReal{
		at("var/run/user"):        {Real: at("run/user"), Exists: true},
		at("run/abs"):             {Real: at("run/user"), Exists: true},
		at("var/run/abs"):         {Real: at("run/user"), Exists: true},
		at("var/run/docker.sock"): {Real: at("run/docker.sock")}, // a host with no docker
		at("run/dangling.sock"):   {Real: "/nonexistent/x.sock"},
		at("var/run/abs/1000"):    {Real: at("run/user/1000")},
		at("absent/a/b"):          {Real: at("absent/a/b")},
	} {
		want.Path = p
		got, err := resolve(p)
		require.NoError(t, err, p)
		require.Equal(t, want, got, p)
		_, serr := os.Stat(p)
		require.Equal(t, serr == nil, got.Exists, "%s: resolve and os.Stat disagree (%v)", p, serr)
	}
	// Shapes no socket can ever appear at: the kernel refuses them, and so
	// does resolve, leaving no host view rather than a guessed location.
	for _, p := range []string{"run/through-file.sock", "run/file-slash.sock", "run/regular/x", "run/through-absent.sock"} {
		_, serr := os.Stat(at(p))
		require.Error(t, serr, "%s: the kernel refuses it", p)
		if got, err := resolve(at(p)); err == nil {
			require.False(t, got.Exists, p)
			require.NotEqual(t, at("run/target.sock"), got.Real, "%s: a lexical .. must not reach target.sock", p)
		}
	}
	got, err := resolve(at("run/loop-a"))
	require.NoError(t, err)
	require.False(t, got.Exists, "a link loop leads nowhere")
	for _, bad := range []string{"run/user", "/run/../etc", "/run/", ""} {
		_, err = resolve(bad)
		require.Error(t, err, bad)
	}
}

// The host table is read on both sides of the resolution and must match
// this process's own; one that moved, a different view, or a read that
// failed leaves no host view at all.
func TestHostViewIsUnavailableWhenTheTableMovesOrCannotBeRead(t *testing.T) {
	tables := func(host []string, self string) func(string) ([]byte, error) {
		return func(p string) ([]byte, error) {
			b := self
			if p == hostTable {
				b, host = host[0], host[1:]
			}
			if b == "" {
				return nil, unix.EACCES
			}
			return []byte(b), nil
		}
	}
	b, reals, err := hostView(tables([]string{"t1", "t1"}, "t1"), []string{"/"})
	require.NoError(t, err)
	require.Equal(t, "t1", string(b))
	require.Equal(t, []nodeevidence.DeniedReal{{Path: "/", Real: "/", Exists: true}}, reals)
	for name, read := range map[string]func(string) ([]byte, error){
		"moved":                tables([]string{"t1", "t2"}, "t1"),
		"another namespace":    tables([]string{"t1", "t1"}, "t2"),
		"first read":           tables([]string{""}, "t1"),
		"own table unreadable": tables([]string{"t1"}, ""),
		"second read":          tables([]string{"t1", ""}, "t1"),
	} {
		b, reals, err := hostView(read, []string{"/"})
		require.Error(t, err, name)
		require.Nil(t, b, name)
		require.Nil(t, reals, name)
	}
}

// Only ENOENT, ENOTDIR, ELOOP, and EINVAL from readlink, mean "absent" or
// "not a link". Every other failure at every call resolve makes leaves the
// host view unavailable rather than reporting the path absent.
func TestEveryResolveFailureButAbsenceIsUnavailable(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Join(root, "run"), 0o755))
	require.NoError(t, os.Symlink("../run", filepath.Join(root, "varrun")))
	present, absent := filepath.Join(root, "run"), filepath.Join(root, "varrun/docker.sock")
	ok := func(string) ([]byte, error) { return []byte("t"), nil }
	open0, readlink0, readlinkat0 := openPath, readlink, readlinkat
	t.Cleanup(func() { openPath, readlink, readlinkat = open0, readlink0, readlinkat0 })
	for _, errno := range []unix.Errno{unix.EACCES, unix.EIO} {
		for site, inject := range map[string]func(){
			"open of the path": func() {
				openPath = func(p string) (int, error) {
					if p == present || p == absent {
						return -1, errno
					}
					return open0(p)
				}
			},
			"open of an ancestor": func() {
				openPath = func(p string) (int, error) {
					if p == absent {
						return -1, unix.ENOENT
					}
					if p == filepath.Join(root, "varrun") {
						return -1, errno
					}
					return open0(p)
				}
			},
			"readlink of the descriptor": func() {
				readlink = func(string) (string, error) { return "", errno }
			},
			"readlink of a component": func() {
				readlinkat = func(int, string) (string, error) { return "", errno }
			},
		} {
			openPath, readlink, readlinkat = open0, readlink0, readlinkat0
			inject()
			_, reals, err := hostView(ok, []string{present, absent})
			require.ErrorIs(t, err, errno, "%s, %v", site, errno)
			require.Nil(t, reals, "%s, %v: no host view", site, errno)
		}
		openPath, readlink, readlinkat = open0, readlink0, readlinkat0
		for name, read := range map[string]func(string) ([]byte, error){
			"host table": func(p string) ([]byte, error) {
				if p == hostTable {
					return nil, errno
				}
				return []byte("t"), nil
			},
			"own table": func(p string) ([]byte, error) {
				if p == selfTable {
					return nil, errno
				}
				return []byte("t"), nil
			},
		} {
			_, reals, err := hostView(read, []string{present})
			require.ErrorIs(t, err, errno, "%s, %v", name, errno)
			require.Nil(t, reals)
		}
	}
}
