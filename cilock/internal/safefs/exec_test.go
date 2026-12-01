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

package safefs

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/testhome"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// TestExecHelper runs only as the child of TestExecRunsTheOpenedInode: it
// opens the copy of this test binary, renames it away, plants a different
// program at its path, and execs the descriptor.
func TestExecHelper(t *testing.T) {
	p := os.Getenv("SAFEFS_EXEC_HELPER")
	if p == "" {
		t.Skip("child of TestExecRunsTheOpenedInode only")
	}
	f, err := OpenExecutable(p)
	require.NoError(t, err)
	require.NoError(t, os.Rename(p, p+".aside"))
	require.NoError(t, os.WriteFile(p, []byte("#!/bin/sh\necho planted\n"), 0o755))
	err = Exec(f, []string{p, "-test.run=^TestExecReportsItsExe$", "-test.count=1"}, []string{"SAFEFS_EXEC_REPORT=1"})
	t.Fatalf("Exec returned: %v", err)
}

// TestExecReportsItsExe runs only as the program TestExecHelper execs: it
// prints what the kernel says it is running. It is this test binary, not a
// shell, so no shell's exec-the-last-command optimisation or multicall
// readlink can change the answer (#13946's merge-group run on a bash and
// uutils runner).
func TestExecReportsItsExe(t *testing.T) {
	if os.Getenv("SAFEFS_EXEC_REPORT") == "" {
		t.Skip("exec'd by TestExecHelper only")
	}
	exe, err := os.Readlink("/proc/self/exe")
	require.NoError(t, err)
	fmt.Printf("exe=%s\n", exe)
}

// What runs is the inode that was opened, even after its path names another
// file, and the program sees its real path as /proc/self/exe, not a memfd.
func TestExecRunsTheOpenedInode(t *testing.T) {
	self, err := os.ReadFile(os.Args[0])
	require.NoError(t, err)
	p := filepath.Join(testhome.OwnedDir(t), "safefs.test")
	require.NoError(t, os.WriteFile(p, self, 0o755))
	cmd := exec.Command(os.Args[0], "-test.run=^TestExecHelper$", "-test.count=1") // #nosec G204 -- this test binary
	cmd.Env = append(os.Environ(), "SAFEFS_EXEC_HELPER="+p)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	require.Contains(t, string(out), "exe="+p+".aside\n")
	require.NotContains(t, string(out), "planted")
}

// guards over every owner and mode the walk can meet, including the cases a
// non-root test cannot build on disk: a sticky directory another user owns.
func TestGuardsRequiresATrustedDirectoryOwner(t *testing.T) {
	const agent, other = 1001, 4242
	st := func(uid uint32, mode uint32) *unix.Stat_t { return &unix.Stat_t{Uid: uid, Mode: unix.S_IFDIR | mode} }
	mine := st(agent, 0o755)
	for name, tc := range map[string]struct {
		dir, entry *unix.Stat_t
		want       bool
	}{
		"agent dir":                    {st(agent, 0o755), mine, true},
		"root dir":                     {st(0, 0o755), mine, true},
		"root sticky /tmp":             {st(0, unix.S_ISVTX|0o777), mine, true},
		"root sticky, foreign entry":   {st(0, unix.S_ISVTX|0o777), st(other, 0o755), false},
		"foreign sticky dir":           {st(other, unix.S_ISVTX|0o777), mine, false},
		"foreign closed dir":           {st(other, 0o755), mine, false},
		"agent dir, group-writable":    {st(agent, 0o775), mine, false},
		"agent dir, world-writable":    {st(agent, 0o777), mine, false},
		"agent sticky, world-writable": {st(agent, unix.S_ISVTX|0o777), mine, true},
	} {
		require.Equal(t, tc.want, owner(agent).guards(tc.dir, tc.entry), name)
	}
}

func openOwned(t *testing.T, p string) error {
	t.Helper()
	f, err := OpenExecutable(p)
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	return CheckOwned(f, uint32(os.Getuid())) // #nosec G115 -- a uid fits
}

func TestCheckOwnedWalksTheRealChain(t *testing.T) {
	base := testhome.OwnedDir(t)
	mk := func(rel string, mode os.FileMode) string {
		d := filepath.Join(base, rel)
		require.NoError(t, os.Mkdir(d, 0o700))
		require.NoError(t, os.Chmod(d, mode))
		return d
	}
	exeIn := func(dir string, mode os.FileMode) string {
		p := filepath.Join(dir, "agent")
		require.NoError(t, os.WriteFile(p, []byte("#!/bin/sh\n"), 0o700))
		require.NoError(t, os.Chmod(p, mode))
		return p
	}
	require.NoError(t, openOwned(t, exeIn(mk("ok", 0o755), 0o755)), "owner-only chain")
	require.NoError(t, openOwned(t, exeIn(mk("sticky", os.ModeSticky|0o777), 0o755)), "sticky dir, own file")

	require.ErrorContains(t, openOwned(t, exeIn(mk("gw-file", 0o755), 0o775)), "writable by group or other")
	require.ErrorContains(t, openOwned(t, exeIn(mk("ow-dir", 0o777), 0o755)), "can be written by a user")
	require.ErrorContains(t, openOwned(t, exeIn(mk("gw-dir", 0o775), 0o755)), "can be written by a user")

	// Opened through a symlink, the walk checks the directory it points at.
	open := mk("open", 0o777)
	exeIn(open, 0o755)
	link := filepath.Join(mk("link", 0o755), "to")
	require.NoError(t, os.Symlink(open, link))
	require.ErrorContains(t, openOwned(t, filepath.Join(link, "agent")), "can be written by a user")

	if os.Getuid() != 0 {
		f, err := OpenExecutable(exeIn(mk("other", 0o755), 0o755))
		require.NoError(t, err)
		require.Error(t, CheckOwned(f, uint32(os.Getuid())+1), "owned by neither root nor the agent") // #nosec G115
		_ = f.Close()
	}
}
