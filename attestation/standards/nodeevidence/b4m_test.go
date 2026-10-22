// jade:ring local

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

package nodeevidence

import (
	"slices"
	"testing"
)

// b4mBoundary is nodeBase with its workspace (/srv/ws, row 414) declared in
// the drop-in, the shape a real launch has.
func b4mBoundary(m Mounts) LaunchBoundary {
	return LaunchBoundary{Mounts: m, Session: Session{MainPID: testPID}, Profile: Profile{Dropins: []Dropin{{
		Directives: []Directive{{"Service", "User", "agent1"}, {"Service", "WorkingDirectory", "/srv/ws"}, {"Service", "ReadWritePaths", "/srv/ws"}},
	}}}}
}

func b4mFailures(lb LaunchBoundary) []Failure {
	var f failures
	checkMounts(&f, lb)
	return f
}

func withRows(rows ...AgentMount) Mounts {
	m := nodeBase()
	m.Agent = append(m.Agent, rows...)
	return m
}

func TestB4mCreditsTheNodeMaskedWorkspace(t *testing.T) {
	for name, lb := range map[string]LaunchBoundary{
		"the workspace bind":         b4mBoundary(nodeBase()),
		"no workspace at all":        {Mounts: nodeBase(), Session: Session{MainPID: testPID}},
		"an nsfs root off the cover": b4mBoundary(withRows(row(540, 332, "0:4", "net:[4026532609]", "/run/netns/x"))),
		// host /run bound under the workspace, every denied path masked there too
		"an ancestor bind, masked": b4mBoundary(withRows(row(500, 414, "0:29", "/", "/srv/ws/run"),
			row(501, 500, "0:29", "/systemd/inaccessible/dir", "/srv/ws/run/user"),
			row(502, 500, "0:29", "/systemd/inaccessible/dir", "/srv/ws/run/dbus"),
			row(503, 500, "0:29", "/systemd/inaccessible/dir", "/srv/ws/run/systemd"),
			row(504, 500, "0:29", "/systemd/inaccessible/sock", "/srv/ws/run/docker.sock"),
			row(505, 500, "0:29", "/systemd/inaccessible/dir", "/srv/ws/run/containerd"),
			row(506, 500, "0:29", "/systemd/inaccessible/dir", "/srv/ws/run/podman"))),
		"the root fs bound again, not recursively": b4mBoundary(withRows(row(600, 414, "259:1", "/", "/srv/ws/host"))),
	} {
		if got := b4mFailures(lb); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// Each case is a capability the agent's operator or a symlink gives an
// attacker: put a host object of a denied path somewhere else in the table,
// or let systemd place the workspace bind somewhere other than the workspace.
func TestB4mRefuses(t *testing.T) {
	perUser := nodeBase()
	perUser.HostCover = append(perUser.HostCover, HostMount{77, 35, "0:55", "/", "/run/user/1500", "tmpfs"})
	perUser.Agent = append(perUser.Agent, row(601, 414, "0:55", "/", "/srv/ws/u"))
	// A node exemption holds only on the host /run's dev: the same root on the
	// per-user tmpfs is an ordinary directory the user can fill.
	perUserNodeRoot := nodeBase()
	perUserNodeRoot.HostCover = perUser.HostCover
	perUserNodeRoot.Agent = append(perUserNodeRoot.Agent, row(601, 414, "0:55", "/systemd/inaccessible/dir", "/srv/ws/u"))
	symlinked := nodeBase()
	symlinked.Agent = slices.DeleteFunc(slices.Clone(symlinked.Agent), func(r AgentMount) bool { return r.Point == "/srv/ws" })
	symlinked.Agent = append(symlinked.Agent, row(414, 313, "0:29", "/dbus", "/run/dbus/x"))
	hidden := nodeBase()
	hidden.Agent = slices.DeleteFunc(slices.Clone(hidden.Agent), func(r AgentMount) bool { return r.Point == "/srv/ws" })
	unavailable := nodeBase()
	unavailable.Status = StatusUnavailable
	for name, lb := range map[string]LaunchBoundary{
		"the dbus directory at a second path":               b4mBoundary(withRows(row(600, 414, "0:29", "/dbus", "/srv/ws/bus"))),
		"a socket below a denied directory":                 b4mBoundary(withRows(row(600, 414, "0:29", "/dbus/system_bus_socket", "/srv/ws/s"))),
		"the host /run, hidden under the ws bind, unmasked": b4mBoundary(withRows(row(500, 313, "0:29", "/", "/srv/ws/run"))),
		"the host /run, unmasked under the ws":              b4mBoundary(withRows(row(500, 414, "0:29", "/", "/srv/ws/run"))),
		"the host /run, masked but for docker":              b4mBoundary(withRows(row(500, 414, "0:29", "/", "/srv/ws/run"), row(501, 500, "0:29", "/systemd/inaccessible/dir", "/srv/ws/run/user"))),
		"an rbind of the root fs carrying /run":             b4mBoundary(withRows(row(600, 414, "259:1", "/", "/srv/ws/h"), row(601, 600, "0:29", "/", "/srv/ws/h/run"))),
		"a per-user tmpfs from below /run/user":             b4mBoundary(perUser),
		"a per-user tmpfs dir named like a systemd node":    b4mBoundary(perUserNodeRoot),
		"an nsfs root on the host /run's dev":               b4mBoundary(withRows(row(600, 414, "0:29", "net:[4026532609]", "/srv/ws/n"))),
		"an exposure covered by a later tmpfs":              b4mBoundary(withRows(row(600, 414, "0:29", "/dbus", "/srv/ws/bus"), row(601, 600, "0:60", "/", "/srv/ws/bus"))),
		"an exposure under a later overmount":               b4mBoundary(withRows(row(600, 414, "0:29", "/dbus", "/srv/ws/bus"), row(601, 414, "0:60", "/", "/srv/ws"))),
		"the workspace symlinked into a denied dir":         b4mBoundary(symlinked),
		"no mount at the workspace":                         b4mBoundary(hidden),
		"the mount table unavailable":                       b4mBoundary(unavailable),
	} {
		got := b4mFailures(lb)
		if len(got) == 0 || slices.ContainsFunc(got, func(f Failure) bool { return f.Check != CheckMounts }) {
			t.Errorf("%s: want B4m failures only, got %+v", name, got)
		}
	}
}
