//go:build linux

// jade:ring local

package nodeinstall

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
	"github.com/stretchr/testify/require"
)

const agent2DropIn = "/etc/systemd/system/cilock-agent@agent2.service.d"

// setupAgent2 makes agent2 the way setup does and records it: useradd --create-home, then a
// workspace it owns, then its drop-in.
func setupAgent2(t *testing.T, f *fakeHost) {
	t.Helper()
	_, err := f.Run("useradd", "--create-home", "--user-group", "--shell", "/usr/sbin/nologin", "agent2")
	require.NoError(t, err)
	require.NoError(t, RecordAccount(f.Host, "agent2", true))
	f.agent(t, "agent2", "/srv/agent2")
	f.mkfile(t, "/srv/agent2/out", "x")
	uid := f.users["agent2"].Uid
	require.NoError(t, RecordWorkspace(f.Host, "/srv/agent2", uid))
	f.OwnerOf = func(p string) (int, error) {
		if strings.HasSuffix(p, "/srv/agent2") || strings.HasSuffix(p, "/home/agent2") {
			return strconv.Atoi(uid)
		}
		return 0, nil
	}
	f.calls = nil
}

func TestInstallRecordsOnlyTheAccountsItCreates(t *testing.T) {
	f := newFake(t)
	require.NoError(t, Install(f.Host))
	c, err := f.readCreated()
	require.NoError(t, err)
	names := make([]string, 0, len(c.Accounts))
	for _, a := range c.Accounts {
		names = append(names, a.Name)
		require.Equal(t, "/nonexistent", a.Home)
		require.False(t, a.RemoveHome)
	}
	require.ElementsMatch(t, []string{nodeunit.NodeUser, nodeunit.NoAgentUser}, names)

	f.calls = nil // a rerun finds both accounts and records nothing new
	require.NoError(t, Install(f.Host))
	c2, err := f.readCreated()
	require.NoError(t, err)
	require.Equal(t, c, c2)
	_, mode := f.read(t, CreatedPath)
	require.Equal(t, os.FileMode(0o600), mode)
}

// Purge deletes what was recorded and nothing shaped like it: agent1 has a drop-in, a workspace
// and an account but no record, so it stays.
func TestUninstallPurgeDeletesOnlyWhatWasRecorded(t *testing.T) {
	f := setupHost(t)
	setupAgent2(t, f)
	var out bytes.Buffer
	require.NoError(t, Uninstall(f.Host, &out, true))

	require.Contains(t, f.calls, "userdel "+nodeunit.NodeUser)
	require.Contains(t, f.calls, "userdel "+nodeunit.NoAgentUser)
	require.Contains(t, f.calls, "userdel agent2")
	require.Contains(t, f.calls, "systemctl stop cilock-agent@agent2.service")
	for _, c := range f.calls {
		require.NotContains(t, c, "agent1", "touched an account nothing records")
	}
	for _, p := range []string{"/srv/agent2", "/home/agent2", agent2DropIn, NodeStateDir, NodeRuntimeDir, SetupStateDir, HandoffDir} {
		require.False(t, f.exists(p), "%s left by --purge", p)
	}
	for _, p := range []string{"/srv/agent1/build.log", agent1DropIn} {
		require.True(t, f.exists(p), "%s of an unrecorded agent removed", p)
	}
	s := out.String()
	lineWith(t, s, "account agent1", "userdel agent1")
	require.NotContains(t, s, "account agent2 ")
	require.NotContains(t, s, "account cilock-node ")
}

// A recorded account or workspace that no longer matches its record was not made by us as it is
// now: purge keeps it and says why.
func TestUninstallPurgeKeepsWhatNoLongerMatchesItsRecord(t *testing.T) {
	for name, change := range map[string]func(f *fakeHost){
		"uid changed":  func(f *fakeHost) { f.users["agent2"].Uid = "1777" },
		"home changed": func(f *fakeHost) { f.users["agent2"].HomeDir = "/home/someone" },
	} {
		t.Run(name, func(t *testing.T) {
			f := setupHost(t)
			setupAgent2(t, f)
			change(f)
			var out bytes.Buffer
			require.NoError(t, Uninstall(f.Host, &out, true))
			require.NotContains(t, f.calls, "userdel agent2")
			require.True(t, f.exists("/home/agent2"), "removed the home of an account it kept")
			require.Contains(t, lineWith(t, out.String(), "account agent2", "userdel agent2"), "kept by --purge")
		})
	}

	f := setupHost(t)
	setupAgent2(t, f)
	f.OwnerOf = func(string) (int, error) { return 0, nil } // the workspace is root's now
	var out bytes.Buffer
	require.NoError(t, Uninstall(f.Host, &out, true))
	require.True(t, f.exists("/srv/agent2/out"), "a workspace no longer owned by the recorded uid was removed")
	require.Contains(t, lineWith(t, out.String(), "/srv/agent2", "rm -rf /srv/agent2"), "kept by --purge")
}

// A record anyone but root could have written is refused, and purge deletes nothing.
func TestUninstallPurgeRefusesARecordItCannotTrust(t *testing.T) {
	for name, spoil := range map[string]func(t *testing.T, f *fakeHost){
		"file not root's": func(t *testing.T, f *fakeHost) {
			f.OwnerOf = func(p string) (int, error) {
				if strings.HasSuffix(p, "created.json") {
					return 998, nil
				}
				return 0, nil
			}
		},
		"dir not root's": func(t *testing.T, f *fakeHost) {
			f.OwnerOf = func(p string) (int, error) {
				if strings.HasSuffix(p, filepath.Dir(CreatedPath)) {
					return 998, nil
				}
				return 0, nil
			}
		},
		"file group writable": func(t *testing.T, f *fakeHost) {
			require.NoError(t, os.Chmod(filepath.Join(f.Root, CreatedPath), 0o620))
		},
		"dir others writable": func(t *testing.T, f *fakeHost) {
			require.NoError(t, os.Chmod(filepath.Join(f.Root, filepath.Dir(CreatedPath)), 0o757))
		},
		"a symlink": func(t *testing.T, f *fakeHost) {
			full := filepath.Join(f.Root, CreatedPath)
			require.NoError(t, os.Rename(full, full+".real"))
			require.NoError(t, os.Symlink(full+".real", full))
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := setupHost(t)
			spoil(t, f)
			require.ErrorContains(t, Uninstall(f.Host, &bytes.Buffer{}, true), "cannot prove")
			for _, c := range f.calls {
				require.NotContains(t, c, "userdel")
			}
			require.True(t, f.exists(NodeStateDir+"/node.json"))
		})
	}
}

// userdel refusing (a survivor process) stops purge with the account still recorded, so the
// rerun finishes the job; the workspace, settled first, is gone and not recorded twice.
func TestUninstallPurgeResumesAfterAFailedUserdel(t *testing.T) {
	f := setupHost(t)
	setupAgent2(t, f)
	f.failed["userdel"] = true
	require.ErrorContains(t, Uninstall(f.Host, &bytes.Buffer{}, true), "userdel")
	require.True(t, f.exists(agent2DropIn), "the drop-in went before the account")
	require.True(t, f.exists(NodeStateDir+"/node.json"), "state removed while the record was unfinished")
	c, err := f.readCreated()
	require.NoError(t, err)
	require.Empty(t, c.Workspaces)
	require.NotEmpty(t, c.Accounts)

	f.failed["userdel"] = false
	var out bytes.Buffer
	require.NoError(t, Uninstall(f.Host, &out, true))
	require.Contains(t, f.calls, "userdel agent2")
	require.False(t, f.exists(agent2DropIn))
	require.NotContains(t, out.String(), "account agent2 ")
}

// #15025: every workspace uninstall prints reached it through ParseDropIn, which takes only what
// nodeevidence.ValidWorkspace admits ([A-Za-z0-9._/-], no element starting with - or .). A
// drop-in naming anything else yields no workspace line, so nothing unquoted reaches a printed
// command.
func TestUninstallPrintsOnlyShellSafeWorkspaces(t *testing.T) {
	for _, bad := range []string{"/srv/a b", "/srv/a;rm -rf /", "/srv/$(id)", "/srv/-rf", "/srv/a`x`", "/srv/a'b", "/srv/../etc"} {
		t.Run(bad, func(t *testing.T) {
			_, err := nodeunit.RenderDropIn(nodeunit.AgentSpec{User: "agent3", Workspace: bad})
			require.Error(t, err, "ValidWorkspace admits %q", bad)

			f := newFake(t)
			require.NoError(t, Install(f.Host))
			f.agent(t, "agent3", "/srv/agent3")
			p, _ := nodeunit.DropInPath("agent3")
			full := filepath.Join(f.Root, p)
			b, err := os.ReadFile(full)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(full, bytes.ReplaceAll(b, []byte("/srv/agent3"), []byte(bad)), 0o644))
			var out bytes.Buffer
			require.NoError(t, Uninstall(f.Host, &out, false))
			require.NotContains(t, out.String(), bad)
		})
	}
}

// userdel done but the drop-in not yet removed: the rerun finds the account gone and still
// removes the drop-in before it lets the record go.
func TestUninstallPurgeFinishesTheDropInAfterTheAccountWentFirst(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores the directory mode this test relies on")
	}
	f := setupHost(t)
	setupAgent2(t, f)
	dir := filepath.Join(f.Root, agent2DropIn)
	require.NoError(t, os.Chmod(dir, 0o555)) // its file cannot be removed
	require.Error(t, Uninstall(f.Host, &bytes.Buffer{}, true))
	require.NotContains(t, f.users, "agent2", "the account should be gone already")

	require.NoError(t, os.Chmod(dir, 0o755))
	require.NoError(t, Uninstall(f.Host, &bytes.Buffer{}, true))
	require.False(t, f.exists(agent2DropIn), "the rerun let the record go without the drop-in")
	c, err := f.readCreated()
	require.True(t, err != nil || len(c.Accounts) == 0)
}

// userdel done but the home not yet removed (userdel --remove can delete the account and then
// fail on the home): the rerun finds the account gone and still removes the home it recorded
// making before it lets the record go.
func TestUninstallPurgeFinishesTheHomeAfterTheAccountWentFirst(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores the directory mode this test relies on")
	}
	f := setupHost(t)
	setupAgent2(t, f)
	f.mkfile(t, "/home/agent2/.profile", "x")
	home := filepath.Join(f.Root, "/home/agent2")
	require.NoError(t, os.Chmod(home, 0o555)) // its file cannot be removed
	require.Error(t, Uninstall(f.Host, &bytes.Buffer{}, true))
	require.NotContains(t, f.users, "agent2", "the account should be gone already")

	require.NoError(t, os.Chmod(home, 0o755))
	require.NoError(t, Uninstall(f.Host, &bytes.Buffer{}, true))
	require.False(t, f.exists("/home/agent2"), "the rerun let the record go without the home")
	c, err := f.readCreated()
	require.True(t, err != nil || len(c.Accounts) == 0)
}

// A recorded home is removed only if it is still /home/<name>, a directory owned by the recorded
// uid; a home recorded as anything else, or not set to be removed, is left.
func TestUninstallPurgeRemovesOnlyTheHomeItMade(t *testing.T) {
	for name, tc := range map[string]struct {
		home       string
		removeHome bool
	}{
		"not made by setup": {"/home/agent2", false},
		"not /home/<name>":  {"/srv", true},
	} {
		t.Run(name, func(t *testing.T) {
			f := setupHost(t)
			setupAgent2(t, f)
			f.users["agent2"].HomeDir = tc.home
			uid, err := strconv.Atoi(f.users["agent2"].Uid)
			require.NoError(t, err)
			f.OwnerOf = func(p string) (int, error) { // each candidate home is the agent's; only the path guard stands
				for _, h := range []string{"/home/agent2", "/srv", "/srv/agent2"} {
					if strings.HasSuffix(p, h) {
						return uid, nil
					}
				}
				return 0, nil
			}
			c, err := f.readCreated()
			require.NoError(t, err)
			for i := range c.Accounts {
				if c.Accounts[i].Name == "agent2" {
					c.Accounts[i].Home, c.Accounts[i].RemoveHome = tc.home, tc.removeHome
				}
			}
			require.NoError(t, f.writeCreated(c))
			f.mkfile(t, "/srv/keep", "x")
			require.NoError(t, Uninstall(f.Host, &bytes.Buffer{}, true))
			require.Contains(t, f.calls, "userdel agent2")
			require.True(t, f.exists(tc.home), "removed a home setup did not record making")
		})
	}
}

// A recorded workspace under a directory someone other than root can change is kept: that
// directory could become a symlink between the check and the delete and send root's delete
// anywhere. Codex #15109 round 3: an agent owning /srv/agent2 swaps pivot for a link to /.
func TestUninstallPurgeKeepsAWorkspaceUnderAnAncestorItCannotTrust(t *testing.T) {
	for name, tc := range map[string]struct {
		ws    string
		setup func(t *testing.T, f *fakeHost)
	}{
		"ancestor owned by the agent": {"/srv/agent2/pivot/ws", func(t *testing.T, f *fakeHost) {}},
		"ancestor writable by others": {"/srv/agent2", func(t *testing.T, f *fakeHost) {
			require.NoError(t, os.Chmod(filepath.Join(f.Root, "/srv"), 0o777))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := setupHost(t)
			setupAgent2(t, f)
			f.mkfile(t, tc.ws+"/f", "x")
			uid, err := strconv.Atoi(f.users["agent2"].Uid)
			require.NoError(t, err)
			f.OwnerOf = func(p string) (int, error) {
				if strings.Contains(p, "/srv/agent2") || strings.HasSuffix(p, "/home/agent2") {
					return uid, nil
				}
				return 0, nil
			}
			c, err := f.readCreated()
			require.NoError(t, err)
			c.Workspaces = []CreatedWorkspace{{Path: tc.ws, UID: f.users["agent2"].Uid}}
			require.NoError(t, f.writeCreated(c))
			tc.setup(t, f)

			var out bytes.Buffer
			require.NoError(t, Uninstall(f.Host, &out, true))
			require.True(t, f.exists(tc.ws+"/f"), "deleted through an ancestor it cannot trust")
			require.Contains(t, lineWith(t, out.String(), tc.ws, rmRF+tc.ws), "kept by --purge")
		})
	}
}

// moveHost is an installed host whose record still sits where hosts installed before #15222 have
// it: Install's record moved to LegacyCreatedPath.
func moveHost(t *testing.T) (*fakeHost, string) {
	t.Helper()
	f := newFake(t)
	require.NoError(t, Install(f.Host))
	rec, _ := f.read(t, CreatedPath)
	require.NoError(t, os.Remove(filepath.Join(f.Root, CreatedPath)))
	f.mkfile(t, LegacyCreatedPath, rec)
	return f, rec
}

// A record only at the old path is read, and the first change writes it to the new path alone.
func TestARecordAtTheOldPathIsReadThenMoved(t *testing.T) {
	f, _ := moveHost(t)
	c, err := f.readCreated()
	require.NoError(t, err)
	require.Len(t, c.Accounts, 2)
	require.NoError(t, RecordWorkspace(f.Host, "/srv/agent1", "1500"))
	require.False(t, f.exists(LegacyCreatedPath), "the old copy outlived the move")
	c, err = f.readCreated()
	require.NoError(t, err)
	require.Len(t, c.Accounts, 2)
	require.Equal(t, []CreatedWorkspace{{Path: "/srv/agent1", UID: "1500"}}, c.Workspaces)
	require.NotContains(t, CreatedPath, oldNodeName)
}

// A new install writes the new path and never the old one.
func TestANewRecordIsWrittenOnlyAtTheNewPath(t *testing.T) {
	f := newFake(t)
	require.NoError(t, Install(f.Host))
	require.True(t, f.exists(CreatedPath))
	require.False(t, f.exists(LegacyCreatedPath))
	require.False(t, f.exists(filepath.Dir(LegacyCreatedPath)))
}

// A move that stopped after the copy leaves two equal records: purge goes ahead and the old copy goes.
func TestTwoEqualRecordsAreOne(t *testing.T) {
	f, rec := moveHost(t)
	f.mkfile(t, CreatedPath, rec)
	require.NoError(t, Uninstall(f.Host, &bytes.Buffer{}, true))
	require.Contains(t, f.calls, "userdel "+nodeunit.NoAgentUser)
	require.False(t, f.exists(LegacyCreatedPath))
}

// Two records that differ cannot both be what install and setup made: purge deletes nothing.
func TestTwoDifferentRecordsAreRefused(t *testing.T) {
	f, _ := moveHost(t)
	f.mkfile(t, CreatedPath, `{"accounts":[],"workspaces":[]}`)
	f.mkfile(t, NodeStateDir+"/node.json", "{}")
	err := Uninstall(f.Host, &bytes.Buffer{}, true)
	require.ErrorContains(t, err, CreatedPath)
	require.ErrorContains(t, err, LegacyCreatedPath)
	require.ErrorContains(t, err, "differ")
	noAccountTouched(t, f.calls)
	require.True(t, f.exists(LegacyCreatedPath))
	require.True(t, f.exists(NodeStateDir+"/node.json"))
	require.ErrorContains(t, RecordWorkspace(f.Host, "/srv/x", "1"), "differ")
}

// The old copy is kept unless the new one landed under directories only root can change.
func TestTheOldRecordStaysWhenTheNewDirectoryIsASymlink(t *testing.T) {
	f, _ := moveHost(t)
	dir := filepath.Join(f.Root, filepath.Dir(CreatedPath))
	require.NoError(t, os.RemoveAll(dir))
	require.NoError(t, os.Symlink(t.TempDir(), dir))
	require.Error(t, RecordWorkspace(f.Host, "/srv/agent1", "1500"))
	require.True(t, f.exists(LegacyCreatedPath))
}

// The record lives outside every directory purge removes: on a host installed before the move, a
// purge that keeps cilockd for cilockd.service keeps its entry, and a purge after the daemon is
// gone deletes the account.
func TestTheMovedRecordOutlivesAPurgeThatKeepsTheDaemonAccount(t *testing.T) {
	f := daemonHost(t, "active")
	rec, _ := f.read(t, CreatedPath)
	require.NoError(t, os.RemoveAll(filepath.Join(f.Root, filepath.Dir(CreatedPath))))
	f.mkfile(t, LegacyCreatedPath, rec)
	require.NoError(t, Uninstall(f.Host, &bytes.Buffer{}, true))
	require.NotContains(t, f.calls, "userdel "+nodeunit.NodeUser)
	require.False(t, f.exists(LegacyCreatedPath))

	require.NoError(t, os.Remove(filepath.Join(f.Root, "/etc/systemd/system", DaemonUnit)))
	f.byArgv[daemonShow] = reply{out: "LoadState=not-found\nActiveState=inactive\n"}
	f.calls = nil
	require.NoError(t, Uninstall(f.Host, &bytes.Buffer{}, true))
	require.Contains(t, f.calls, "userdel "+nodeunit.NodeUser)
}
