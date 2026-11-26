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

package nodeinstall

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// setIDHost is a host whose one enabled agent, agent1, is this test's own uid,
// so files the test creates are the agent's.
func setIDHost(t *testing.T) Host {
	t.Helper()
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "etc/systemd/system/cilock-agent@agent1.service.d"), 0o755))
	uid := strconv.Itoa(os.Getuid())
	return Host{Root: root, LookupUser: func(name string) (*user.User, error) {
		if name != "agent1" {
			return nil, user.UnknownUserError(name)
		}
		return &user.User{Username: name, Uid: uid}, nil
	}}
}

func writeMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte("not run by any test"), 0o600))
	require.NoError(t, os.Chmod(path, mode))
}

// suidMounts stands in for statfs: each directory takes the kind of the
// longest mount path it sits under ("nosuid", "suid" or "pseudo"), and is suid
// under none (the test's temp dir is often nosuid itself).
func suidMounts(t *testing.T, kinds map[string]string) {
	t.Helper()
	orig := mountKind
	mountKind = func(dir string) (bool, bool, error) {
		best, kind := "", "suid"
		for m, k := range kinds {
			if (dir == m || strings.HasPrefix(dir, m+"/")) && len(m) > len(best) {
				best, kind = m, k
			}
		}
		return kind == "pseudo", kind != "suid", nil
	}
	t.Cleanup(func() { mountKind = orig })
}

func noFileCaps(t *testing.T, with ...string) {
	t.Helper()
	orig := hasFileCaps
	hasFileCaps = func(p string) (bool, error) { return slices.Contains(with, p), nil }
	t.Cleanup(func() { hasFileCaps = orig })
}

// #15269: a set-user-ID file the agent's account owned before it was dedicated
// makes any process that runs it the agent, outside any launch. Doctor names it.
func TestDoctorFailsAnAgentOwnedSetUIDFile(t *testing.T) {
	h := setIDHost(t)
	suidMounts(t, nil)
	noFileCaps(t)
	writeMode(t, filepath.Join(h.Root, "home/agent1/bin/plain"), 0o755)
	require.Equal(t, statusPass, agentSetIDCheck(h).Status, "a file with no set-user-ID bit is not a way in")

	writeMode(t, filepath.Join(h.Root, "home/agent1/bin/su-me"), 0o755|os.ModeSetuid)
	c := agentSetIDCheck(h)
	require.Equal(t, statusFail, c.Status, c.Detail)
	require.Contains(t, c.Detail, "/home/agent1/bin/su-me")
	require.NotContains(t, c.Detail, h.Root, "the path is named as the host sees it")
}

// Doctor runs the check: an enabled agent owning a set-user-ID file fails it.
func TestDoctorRunsTheAgentSetIDCheck(t *testing.T) {
	f := newFake(t)
	suidMounts(t, nil)
	noFileCaps(t)
	f.users["agent1"].Uid = strconv.Itoa(os.Getuid())
	require.NoError(t, os.MkdirAll(filepath.Join(f.Root, "etc/systemd/system/cilock-agent@agent1.service.d"), 0o755))
	require.Equal(t, statusPass, agentSetIDCheck(Host{Root: t.TempDir()}).Status, "no agent enabled, as at setup")
	require.Equal(t, statusPass, find(t, Doctor(f.Host), "agent-setid-files").Status)
	writeMode(t, filepath.Join(f.Root, "home/agent1/su-me"), 0o755|os.ModeSetuid)
	require.Equal(t, statusFail, find(t, Doctor(f.Host), "agent-setid-files").Status)
}

// A file carrying security.capability is the same way in.
func TestDoctorFailsAnAgentOwnedFileCapabilityFile(t *testing.T) {
	h := setIDHost(t)
	suidMounts(t, nil)
	capped := filepath.Join(h.Root, "opt/tool")
	writeMode(t, capped, 0o755)
	noFileCaps(t, capped)
	c := agentSetIDCheck(h)
	require.Equal(t, statusFail, c.Status, c.Detail)
	require.Contains(t, c.Detail, "/opt/tool (file capabilities)")
}

// A nosuid mount ignores both on exec, so its own files are not reported; a
// suid mount beneath it still is (a build volume under /run).
func TestDoctorSkipsNosuidMountsButNotTheMountsUnderThem(t *testing.T) {
	h := setIDHost(t)
	noFileCaps(t)
	run := filepath.Join(h.Root, "run")
	writeMode(t, filepath.Join(run, "x/su-me"), 0o755|os.ModeSetuid)
	suidMounts(t, map[string]string{run: "nosuid"})
	require.Equal(t, statusPass, agentSetIDCheck(h).Status)
	writeMode(t, filepath.Join(run, "build/su-me"), 0o755|os.ModeSetuid)
	suidMounts(t, map[string]string{run: "nosuid", filepath.Join(run, "build"): "suid"})
	c := agentSetIDCheck(h)
	require.Equal(t, statusFail, c.Status, c.Detail)
	require.Contains(t, c.Detail, "/run/build/su-me (set-user-ID)")
	require.NotContains(t, c.Detail, "/run/x/su-me")
	// One file bound over a nosuid directory takes its own mount's flags.
	bound := filepath.Join(run, "x/su-me")
	suidMounts(t, map[string]string{run: "nosuid", bound: "suid"})
	c = agentSetIDCheck(h)
	require.Contains(t, c.Detail, "/run/x/su-me (set-user-ID)")
}

// /proc and /sys are not walked, but a mount beneath one is, from mountinfo.
func TestDoctorWalksMountsBeneathAPseudoFilesystem(t *testing.T) {
	h := setIDHost(t)
	noFileCaps(t)
	proc, inner := filepath.Join(h.Root, "proc"), filepath.Join(h.Root, "proc/fs/vol")
	writeMode(t, filepath.Join(inner, "su-me"), 0o755|os.ModeSetuid)
	suidMounts(t, map[string]string{proc: "pseudo", inner: "suid"})
	orig := mountPoints
	t.Cleanup(func() { mountPoints = orig })
	mountPoints = func(string) ([]string, error) { return []string{h.Root, proc}, nil }
	require.Equal(t, statusPass, agentSetIDCheck(h).Status, "nothing mounted beneath /proc")
	mountPoints = func(string) ([]string, error) { return []string{h.Root, proc, inner}, nil }
	require.Equal(t, statusFail, agentSetIDCheck(h).Status)
	mountPoints = func(string) ([]string, error) { return nil, errors.New("no mountinfo") }
	require.Equal(t, statusWarn, agentSetIDCheck(h).Status, "unread mountinfo leaves the pseudo mounts' children unscanned")
}

// Files another uid owns are not the agent's way in.
func TestDoctorIgnoresSetUIDFilesOfOtherAccounts(t *testing.T) {
	h := setIDHost(t)
	suidMounts(t, nil)
	noFileCaps(t)
	writeMode(t, filepath.Join(h.Root, "usr/bin/passwd"), 0o755|os.ModeSetuid)
	h.LookupUser = func(name string) (*user.User, error) {
		return &user.User{Username: name, Uid: strconv.Itoa(os.Getuid() + 1)}, nil
	}
	require.Equal(t, statusPass, agentSetIDCheck(h).Status)
}

// A scan that cannot answer never passes: an unknown account, an unreadable
// directory or a mount that cannot be read all warn.
func TestDoctorSetIDScanNeverPassesWhatItCouldNotRead(t *testing.T) {
	h := setIDHost(t)
	suidMounts(t, nil)
	noFileCaps(t)
	require.NoError(t, os.MkdirAll(filepath.Join(h.Root, "etc/systemd/system/cilock-agent@ghost.service.d"), 0o755))
	require.Equal(t, statusWarn, agentSetIDCheck(h).Status, "an enabled agent with no account")

	writeMode(t, filepath.Join(h.Root, "home/agent1/su-me"), 0o755|os.ModeSetuid)
	require.Equal(t, statusFail, agentSetIDCheck(h).Status, "a finding for a resolved account wins over the one that did not resolve")

	h = setIDHost(t)
	orig := mountKind
	mountKind = func(string) (bool, bool, error) { return false, false, errors.New("statfs refused") }
	c := agentSetIDCheck(h)
	mountKind = orig
	require.Equal(t, statusWarn, c.Status, c.Detail)
	require.Contains(t, c.Detail, "incomplete")

	h = setIDHost(t)
	writeMode(t, filepath.Join(h.Root, "opt/tool"), 0o755)
	origCaps := hasFileCaps
	t.Cleanup(func() { hasFileCaps = origCaps })
	hasFileCaps = func(string) (bool, error) { return false, unix.EIO }
	require.Equal(t, statusWarn, agentSetIDCheck(h).Status, "an xattr read that failed is not read as no capability")
}

// The report is bounded; one path is enough to fail.
func TestDoctorSetIDReportIsBounded(t *testing.T) {
	h := setIDHost(t)
	suidMounts(t, nil)
	noFileCaps(t)
	for i := 0; i < maxSetIDReport+3; i++ {
		writeMode(t, filepath.Join(h.Root, "bin", "s"+strconv.Itoa(i)), 0o755|os.ModeSetuid)
	}
	c := agentSetIDCheck(h)
	require.Equal(t, statusFail, c.Status)
	require.Equal(t, maxSetIDReport, strings.Count(c.Detail, "/bin/s"), c.Detail)
}
