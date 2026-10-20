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
	"math/rand"
	"path"
	"strings"
	"testing"
)

const testPID = 4242

// maskBase is the a2cprobe box: the agent's /run is the profile's fresh
// tmpfs (0:51) over the root fs, and the host /run is tmpfs 0:29.
func maskBase() Mounts {
	m := Mounts{Status: StatusObserved, Source: "node:/proc/mountinfo", PID: testPID,
		Agent: []AgentMount{row(313, 68, "259:1", "/", "/"), row(332, 313, "0:51", "/", "/run"),
			row(316, 313, "0:29", "/systemd/inaccessible/dir", "/home"), row(414, 313, "259:1", "/srv/ws", "/srv/ws")},
		HostCover: []HostMount{{28, 1, "259:1", "/", "/", "ext4"}, {35, 28, "0:29", "/", "/run", "tmpfs"}},
	}
	for _, p := range RequiredDeniedPaths {
		m.DeniedReal = append(m.DeniedReal, DeniedReal{Path: p, Real: strings.Replace(p, "/var/run/", "/run/", 1), Exists: true})
	}
	return m
}

func row(id, parent int, dev, root, point string) AgentMount {
	return AgentMount{ID: id, Parent: parent, Dev: dev, Root: root, Point: point}
}

// maskedAll reports, for each denied real path, whether the rows mask it.
func maskedAll(t *testing.T, m Mounts) map[string]string {
	t.Helper()
	out := map[string]string{}
	v, why := newMaskView(m, testPID)
	for _, d := range m.DeniedReal {
		if ok := v != nil; ok {
			if ok, why = v.masked(d.Real); ok {
				continue
			}
		}
		out[d.Real] = why
	}
	return out
}

// nodeBase masks every denied path with systemd nodes, the masks B5 credits.
func nodeBase() Mounts {
	m := maskBase()
	m.Agent = nodeMasked(m.Agent)
	return m
}

func TestMaskNodeBaseMasksEveryDeniedPath(t *testing.T) {
	if bad := maskedAll(t, nodeBase()); len(bad) != 0 {
		t.Fatalf("node-masked table: %v", bad)
	}
}

// The profile's fresh tmpfs at /run is not credited until the rows can prove
// it (F1d): every denied path under it fails with reasonFreshUnproven.
func TestMaskFreshTmpfsIsNotProvenYet(t *testing.T) {
	bad := maskedAll(t, maskBase())
	for _, d := range maskBase().DeniedReal {
		if bad[d.Real] != reasonFreshUnproven {
			t.Errorf("%s: %q, want the fresh-tmpfs reason", d.Real, bad[d.Real])
		}
	}
}

// Each case changes the node-masked rows so /run/dbus is not shown inaccessible.
func TestMaskRefuses(t *testing.T) {
	under := func(rows ...AgentMount) func(*Mounts) { // the agent's /run is host /run, unmasked
		return func(m *Mounts) {
			m.Agent = maskBase().Agent
			m.Agent[1] = row(332, 313, "0:29", "/", "/run")
			m.Agent = append(m.Agent, rows...)
		}
	}
	cases := map[string]func(*Mounts){
		"top of the stack: host /run over the masks": func(m *Mounts) { m.Agent = append(m.Agent, row(600, 332, "0:29", "/", "/run")) },
		"a mask kind outside the six":                under(row(600, 332, "0:29", "/systemd/inaccessible/nosuch", "/run/dbus")),
		"mask root with a suffix":                    under(row(600, 332, "0:29", "/systemd/inaccessible/dir/x", "/run/dbus")),
		"mask root, agent's own tmpfs":               under(row(600, 332, "0:51", "/systemd/inaccessible/dir", "/run/dbus")),
		"mask root without the prefix":               under(row(600, 332, "0:29", "/inaccessible/dir", "/run/dbus")),
		"mask root not on the run dev":               under(row(600, 332, "0:77", "/systemd/inaccessible/dir", "/run/dbus")),
		"sock node over an ancestor":                 under(row(600, 332, "0:29", "/systemd/inaccessible/sock", "/run")),
		"re-exposed under a mask": under(
			row(600, 332, "0:29", "/systemd/inaccessible/dir", "/run"),
			row(601, 600, "0:29", "/dbus", "/run/dbus")),
		"mask hidden by a later overmount of /run": under(
			row(600, 332, "0:29", "/systemd/inaccessible/dir", "/run/dbus"),
			row(601, 332, "0:29", "/", "/run")),
		"two siblings on one point": func(m *Mounts) { m.Agent = append(m.Agent, row(600, 313, "0:52", "/", "/run")) },
		"no single agent root":      func(m *Mounts) { m.Agent = append(m.Agent, row(1, 0, "0:1", "/", "/")) },
		"duplicate mount id":        func(m *Mounts) { m.Agent = append(m.Agent, row(332, 313, "0:52", "/", "/tmp")) },
		"unclean agent root":        func(m *Mounts) { m.Agent[2].Root = "/systemd/inaccessible/dir/../x" },
		"unclean agent point":       func(m *Mounts) { m.Agent[1].Point = "/run/" },
		// Nodes derive from the top host /run: a node on the hidden one is not a mask.
		"node on a host /run stacked over": func(m *Mounts) {
			m.Agent[1] = row(332, 313, "0:29", "/systemd/inaccessible/dir", "/run")
			m.HostCover = append(m.HostCover, HostMount{36, 35, "0:30", "/", "/run", "tmpfs"})
		},
		"host /run not tmpfs":    func(m *Mounts) { m.HostCover[1].FSType = "ext4" },
		"host /run not a mount":  func(m *Mounts) { m.HostCover = m.HostCover[:1] },
		"host cover has no root": func(m *Mounts) { m.HostCover = m.HostCover[1:] },
		"status failed":          func(m *Mounts) { m.Status = "failed" },
		"status unavailable":     func(m *Mounts) { m.Status = "unavailable" },
		"another pid":            func(m *Mounts) { m.PID = testPID + 1 },
		"over the cap": func(m *Mounts) {
			for i := range MaxAgentMounts {
				m.Agent = append(m.Agent, row(1000+i, 414, "259:1", "/srv/ws", "/srv/ws"))
			}
		},
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			m := nodeBase()
			mut(&m)
			if _, bad := maskedAll(t, m)["/run/dbus"]; !bad {
				t.Fatalf("/run/dbus credited as inaccessible: %+v", m.Agent)
			}
		})
	}
}

// The mask nodes systemd binds: the host /run cover's root, then
// systemd/inaccessible/<kind>; any kind exactly at the path, dir over an ancestor.
func TestMaskCreditsSystemdNodes(t *testing.T) {
	for name, rows := range map[string][]AgentMount{
		"sock at the path": {row(600, 332, "0:29", "/systemd/inaccessible/sock", "/run/dbus")},
		"dir at the path":  {row(600, 332, "0:29", "/systemd/inaccessible/dir", "/run/dbus")},
		"dir over /run":    {row(600, 332, "0:29", "/systemd/inaccessible/dir", "/run")},
		"remasked after re-exposure": {
			row(600, 332, "0:29", "/", "/run/dbus"),
			row(601, 600, "0:29", "/systemd/inaccessible/dir", "/run/dbus")},
	} {
		t.Run(name, func(t *testing.T) {
			m := maskBase()
			m.Agent[1] = row(332, 313, "0:29", "/", "/run")
			if name != "dir over /run" {
				for _, p := range []string{"/run/user", "/run/systemd", "/run/docker.sock", "/run/containerd", "/run/podman"} {
					m.Agent = append(m.Agent, row(700+len(m.Agent), 332, "0:29", "/systemd/inaccessible/dir", p))
				}
			}
			m.Agent = append(m.Agent, rows...)
			if bad := maskedAll(t, m); len(bad) != 0 {
				t.Fatalf("%v", bad)
			}
		})
	}
}

// Node roots derive from the host /run cover's root, not a fixed prefix, and
// a containerised manager's /run/host/inaccessible is not credited.
func TestMaskNodeRootsDeriveFromTheHostRun(t *testing.T) {
	m := maskBase()
	m.HostCover[1].Root = "/r"
	m.Agent[1] = row(332, 313, "0:29", "/r", "/run")
	m.Agent = append(m.Agent, row(600, 332, "0:29", "/r/systemd/inaccessible/dir", "/run"))
	if bad := maskedAll(t, m); len(bad) != 0 {
		t.Fatalf("host /run root /r: %v", bad)
	}
	m.Agent[len(m.Agent)-1].Root = "/systemd/inaccessible/dir"
	if len(maskedAll(t, m)) == 0 {
		t.Fatal("a hard-coded /systemd/inaccessible root was credited on a host /run rooted at /r")
	}
	// A containerised manager's /run/host/inaccessible is not credited.
	m = maskBase()
	m.Agent[1] = row(332, 313, "0:29", "/host/inaccessible/dir", "/run")
	if len(maskedAll(t, m)) == 0 {
		t.Fatal("/run/host/inaccessible credited")
	}
}

// FuzzMaskNeverCreditsAnExposedPath builds the agent table by mounting, in a
// model that tracks what each path shows, then emits the rows the kernel
// would print. The model is the oracle: masked() must never credit a denied
// path the model resolves to the host /run's own object.
func FuzzMaskNeverCreditsAnExposedPath(f *testing.F) {
	for _, s := range []int64{1, 2, 3, 42, 1 << 20} {
		f.Add(s)
	}
	f.Fuzz(checkMaskSeed)
}

// TestMaskModelSeeds runs the fuzz property over fixed seeds on every test run.
func TestMaskModelSeeds(t *testing.T) {
	for seed := range int64(5000) {
		checkMaskSeed(t, seed)
	}
}

func checkMaskSeed(t *testing.T, seed int64) {
	rng := rand.New(rand.NewSource(seed))
	points := []string{"/run", "/run/user", "/run/dbus", "/run/systemd", "/run/docker.sock", "/srv/ws", "/srv/ws/run", "/home", "/"}
	devs := []string{"0:29", "0:29", "0:51", "0:77", "259:1"}
	roots := []string{"/", "/dbus", "/user", "/systemd", "/systemd/inaccessible/dir", "/systemd/inaccessible/sock", "/srv/ws"}
	m := maskBase()
	m.Agent = m.Agent[:1]
	type mnt struct {
		id               int
		dev, root, point string
	}
	view := map[string]mnt{"/": {313, "259:1", "/", "/"}} // the visible mount at each point
	resolveModel := func(p string) mnt {
		best := view["/"]
		for pt, x := range view {
			if (pt == "/" || p == pt || strings.HasPrefix(p, pt+"/")) && len(pt) > len(best.point) {
				best = x
			}
		}
		return best
	}
	for i := range 1 + rng.Intn(8) {
		x := mnt{500 + i, devs[rng.Intn(len(devs))], roots[rng.Intn(len(roots))], points[rng.Intn(len(points))]}
		parent := resolveModel(x.point)
		for pt := range view {
			if x.point == "/" || pt == x.point || strings.HasPrefix(pt, x.point+"/") {
				delete(view, pt)
			}
		}
		view[x.point] = x
		m.Agent = append(m.Agent, row(x.id, parent.id, x.dev, x.root, x.point))
	}
	v, _ := newMaskView(m, testPID)
	if v == nil {
		return
	}
	for _, d := range m.DeniedReal {
		x := resolveModel(d.Real)
		content := path.Join(x.root, strings.TrimPrefix(d.Real, x.point))
		exposed := x.dev == "0:29" && content == strings.TrimPrefix(d.Real, "/run")
		if ok, _ := v.masked(d.Real); ok && exposed {
			t.Fatalf("seed %d: %s credited, but it shows host /run%s through mount %d\n%+v", seed, d.Real, content, x.id, m.Agent)
		}
	}
}
