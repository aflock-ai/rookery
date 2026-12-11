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

package nodesetup

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
	"github.com/stretchr/testify/require"
)

// #15157: the last step installs cilockd-node.service and starts it; a rerun
// with nothing changed only enables and starts it, so a running node is not
// restarted.
func TestRunHostServesAsTheNodeAccount(t *testing.T) {
	f := newHost(t)
	out, err := runSetup(t, f, defaults())
	require.NoError(t, err)
	unit, err := os.ReadFile(filepath.Join(f.Root, nodeunit.ServeUnitPath))
	require.NoError(t, err)
	want, err := nodeunit.ServeUnit("https://platform.example.com", NodeStateDir)
	require.NoError(t, err)
	require.Equal(t, want, string(unit))
	fi, err := os.Stat(filepath.Join(f.Root, nodeunit.ServeUnitPath))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o644), fi.Mode().Perm())
	restart := []string{"systemctl daemon-reload", "systemctl enable " + nodeunit.ServeUnitName, "systemctl restart " + nodeunit.ServeUnitName}
	require.Equal(t, restart, f.calls[len(f.calls)-3:])
	require.Contains(t, out, "6/6 Start the node")

	f.calls = nil
	_, err = runSetup(t, f, defaults())
	require.NoError(t, err)
	require.Equal(t, "systemctl enable --now "+nodeunit.ServeUnitName, f.calls[len(f.calls)-1])
	require.NotContains(t, f.calls, "systemctl restart "+nodeunit.ServeUnitName)
}

// A unit that differs from what setup renders is replaced and restarted.
func TestRunHostReplacesAnEditedServeUnit(t *testing.T) {
	f := newHost(t)
	_, err := runSetup(t, f, defaults())
	require.NoError(t, err)
	p := filepath.Join(f.Root, nodeunit.ServeUnitPath)
	require.NoError(t, os.WriteFile(p, []byte("[Service]\nUser=root\n"), 0o644))
	f.calls = nil
	_, err = runSetup(t, f, defaults())
	require.NoError(t, err)
	require.Contains(t, f.calls, "systemctl restart "+nodeunit.ServeUnitName)
	b, err := os.ReadFile(p)
	require.NoError(t, err)
	require.NotContains(t, string(b), "User=root")
}

const stopgap = "[Service]\nUser=cilockd\nExecStart=/usr/local/bin/cilock node serve --platform-url https://platform.example.com\n"

// loaded is what `systemctl show` answers for a unit systemd loaded from p,
// with no drop-ins, whose one ExecStart runs argv.
func loaded(p, argv string) string {
	return "ExecStart={ path=" + strings.Fields(argv)[0] + " ; argv[]=" + argv + " ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n" +
		"FragmentPath=" + p + "\nDropInPaths=\nNeedDaemonReload=no\n"
}

// A failed restart is owed until one succeeds: the rerun finds the unit's
// bytes already written and must still restart, or the old process keeps
// serving the node.
func TestRunHostRetriesARestartThatFailed(t *testing.T) {
	f := newHost(t)
	restart := "systemctl restart " + nodeunit.ServeUnitName
	f.failCall[restart] = true
	_, err := runSetup(t, f, defaults())
	require.ErrorContains(t, err, "restart")

	delete(f.failCall, restart)
	f.calls = nil
	_, err = runSetup(t, f, defaults())
	require.NoError(t, err)
	require.Contains(t, f.calls, restart, "the rerun did not restart the node onto the new unit")

	f.calls = nil
	_, err = runSetup(t, f, defaults())
	require.NoError(t, err)
	require.NotContains(t, f.calls, restart, "a restart that succeeded is owed again")
}

// The hand-written node-serve units the ALPS 2 runs used as stopgaps listen
// on the same socket: setup stops and removes each before it starts its own.
func TestRunHostRemovesHandWrittenServeStopgaps(t *testing.T) {
	for _, name := range []string{"cilockd-node-serve.service", "cilock-node-serve.service"} {
		f := newHost(t)
		p := filepath.Join(f.Root, "/etc/systemd/system", name)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(stopgap), 0o644))
		f.show[name] = loaded(filepath.Join("/etc/systemd/system", name), "/usr/local/bin/cilock node serve --platform-url https://platform.example.com")
		_, err := runSetup(t, f, defaults())
		require.NoError(t, err, name)
		_, err = os.Stat(p)
		require.True(t, os.IsNotExist(err), "%s is still there", name)
		stop := slices.Index(f.calls, "systemctl disable --now "+name)
		start := slices.Index(f.calls, "systemctl restart "+nodeunit.ServeUnitName)
		require.NotEqual(t, -1, stop, name)
		require.Less(t, stop, start, "%s was stopped after the node's unit started", name)
	}
}

// A unit under a stopgap's name that does not serve the node is not setup's
// to delete: setup refuses and starts nothing.
func TestRunHostRefusesAStopgapNameThatIsNotTheNode(t *testing.T) {
	f := newHost(t)
	p := filepath.Join(f.Root, "/etc/systemd/system/cilockd-node-serve.service")
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
	require.NoError(t, os.WriteFile(p, []byte("[Service]\nExecStart=/usr/bin/something-else\n"), 0o644))
	_, err := runSetup(t, f, defaults())
	require.ErrorContains(t, err, "cilockd-node-serve.service")
	_, statErr := os.Stat(p)
	require.NoError(t, statErr, "setup deleted a unit it does not own")
	for _, c := range f.calls {
		require.NotContains(t, c, nodeunit.ServeUnitName, "the node started beside a unit setup could not remove")
	}
}

// What systemd runs decides, never one ExecStart line of the file: a reset
// and a replacement, a drop-in, a file systemd has not reloaded, a unit
// loaded from elsewhere, or one whose executed path is not its argv[0]
// (ExecStart=@/usr/bin/x cilock node serve, #15270) is not a stopgap setup
// may delete.
func TestRunHostRefusesAStopgapSystemdDoesNotRunAsTheNode(t *testing.T) {
	const name = "cilockd-node-serve.service"
	p := filepath.Join("/etc/systemd/system", name)
	serveArgv := "/usr/local/bin/cilock node serve --platform-url https://platform.example.com"
	reset := stopgap + "ExecStart=\nExecStart=/usr/bin/something-else\n"
	for why, c := range map[string]struct{ file, show string }{
		"reset and replaced": {reset, loaded(p, "/usr/bin/something-else")},
		"two commands":       {stopgap, loaded(p, serveArgv) + "ExecStart={ path=/usr/bin/x ; argv[]=/usr/bin/x ; ignore_errors=no }\n"},
		"path differs":       {stopgap, strings.Replace(loaded(p, serveArgv), "{ path=/usr/local/bin/cilock ;", "{ path=/usr/bin/x ;", 1)},
		"drop-in":            {stopgap, strings.Replace(loaded(p, serveArgv), "DropInPaths=", "DropInPaths=/etc/systemd/system/"+name+".d/override.conf", 1)},
		"not reloaded":       {stopgap, strings.Replace(loaded(p, serveArgv), "NeedDaemonReload=no", "NeedDaemonReload=yes", 1)},
		"elsewhere":          {stopgap, strings.Replace(loaded(p, serveArgv), "FragmentPath="+p, "FragmentPath=/run/systemd/system.control/"+name, 1)},
		"no answer":          {stopgap, ""},
	} {
		f := newHost(t)
		full := filepath.Join(f.Root, p)
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		require.NoError(t, os.WriteFile(full, []byte(c.file), 0o644))
		f.show[name] = c.show
		_, err := runSetup(t, f, defaults())
		require.ErrorContains(t, err, name, why)
		_, statErr := os.Stat(full)
		require.NoError(t, statErr, "%s: setup deleted a unit systemd does not run as the node", why)
		require.NotContains(t, f.calls, "systemctl disable --now "+name, why)
	}
}

// writeRootFile writes once, then reports nothing to do for the same bytes.
func TestWriteRootFileIsIdempotent(t *testing.T) {
	f := newHost(t)
	changed, err := writeRootFile(f.Host, "/etc/example/x.conf", "a\n")
	require.NoError(t, err)
	require.True(t, changed)
	changed, err = writeRootFile(f.Host, "/etc/example/x.conf", "a\n")
	require.NoError(t, err)
	require.False(t, changed)
	entries, err := os.ReadDir(filepath.Join(f.Root, "/etc/example"))
	require.NoError(t, err)
	require.Len(t, entries, 1, "no temp file is left behind")
}

// Setup from an instance's tags (--tenant-from-ec2-tag) installs the compute
// node: the same unit, serving the workspace link too (c6f.md).
func TestRunHostOnAComputeWorkspaceServesTheLink(t *testing.T) {
	f := newHost(t)
	d := defaults()
	d.AWSInstanceID = "i-053c359ab31c43198"
	_, err := runSetup(t, f, d)
	require.NoError(t, err)
	unit, err := os.ReadFile(filepath.Join(f.Root, nodeunit.ServeUnitPath))
	require.NoError(t, err)
	want, err := nodeunit.ComputeServeUnit("https://platform.example.com", NodeStateDir, DefaultAgent)
	require.NoError(t, err)
	require.Equal(t, want, string(unit))
	tmpfiles, err := os.ReadFile(filepath.Join(f.Root, computeTmpfiles))
	require.NoError(t, err)
	require.Equal(t, "d /var/lib/pushgate/compute 2751 cilockd "+f.users[DefaultAgent].Gid+" -\n"+
		"d /var/lib/pushgate/compute/fill 2750 cilockd pushgate-fill -\n"+
		"d /var/lib/pushgate/compute/fill-out 2750 pushgate-fill cilockd -\n"+
		"d /var/lib/pushgate/compute/modcache 2710 pushgate-fill "+f.users[DefaultAgent].Gid+" -\n", string(tmpfiles))
	require.Contains(t, f.calls, "useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --user-group pushgate-fill")
	require.Contains(t, f.calls, "systemd-tmpfiles --create "+computeTmpfiles)

}
