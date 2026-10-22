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
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
)

// B5 decides from the raw mount rows, never the node's denied[].status: a
// path is masked when the agent mount it resolves into (the top of every
// stack) is a systemd InaccessiblePaths node (v255 namespace.c): the host /run
// cover's dev, root exactly <its root>/systemd/inaccessible/<kind>, at the
// path or a dir node over an ancestor. Aliases elsewhere are B4m's.
// TemporaryFileSystem=/run is not credited until the rows prove it fresh (F1d):
// no fstype and no host-wide devs, so a populated fs there looks alike.
const reasonFreshUnproven = "the rows cannot show /run is the profile's fresh tmpfs (no fstype, no host-wide devs)"

var maskKinds = []string{"dir", "reg", "fifo", "sock", "chr", "blk"}

var nsfsRoot = regexp.MustCompile(`^[a-z]+:\[[0-9]+\]$`)

type mountRow struct {
	ID, Parent       int
	Dev, Root, Point string
	FSType           string
}

type maskView struct {
	agent []mountRow
	host  []mountRow
	run   mountRow // the host /run cover
	nodes []string
}

// newMaskView checks the table as a whole; nil and the reason when it cannot
// show anything masked.
func newMaskView(m Mounts, mainPID int) (*maskView, string) {
	switch {
	case m.Status != StatusObserved:
		return nil, fmt.Sprintf("the mount table was not observed (%s)", m.Status)
	case m.PID != mainPID:
		return nil, fmt.Sprintf("the mount table is pid %d's, the session's main pid is %d", m.PID, mainPID)
	case len(m.Agent) > MaxAgentMounts || len(m.HostCover) > MaxAgentMounts:
		return nil, fmt.Sprintf("the mount table is over the %d-row cap", MaxAgentMounts)
	}
	v := &maskView{}
	for _, a := range m.Agent {
		v.agent = append(v.agent, mountRow{ID: a.ID, Parent: a.Parent, Dev: a.Dev, Root: a.Root, Point: a.Point})
	}
	var host []mountRow
	for _, h := range m.HostCover {
		host = append(host, mountRow(h))
	}
	for _, rows := range [][]mountRow{v.agent, host} {
		if err := wellFormed(rows); err != nil {
			return nil, err.Error()
		}
	}
	run, err := resolve(host, "/run")
	if err != nil || run.Point != "/run" || run.FSType != "tmpfs" || !strings.HasPrefix(run.Root, "/") {
		return nil, fmt.Sprintf("the host /run is not one tmpfs mount (%+v, %v)", run, err)
	}
	v.run, v.host = run, host
	for _, k := range maskKinds {
		v.nodes = append(v.nodes, path.Join(run.Root, "systemd/inaccessible", k))
	}
	return v, ""
}

// masked reports whether real resolves to a mask, and why not when it does not.
func (v *maskView) masked(real string) (bool, string) {
	m, err := resolve(v.agent, real)
	if err != nil {
		return false, err.Error()
	}
	switch {
	case v.isNode(m, real):
		return true, ""
	case m.Point == "/run" && m.Root == "/" && m.Dev != v.run.Dev:
		return false, reasonFreshUnproven
	}
	return false, fmt.Sprintf("it resolves to mount %d (dev %s, root %s, at %s), not a systemd inaccessible node", m.ID, m.Dev, m.Root, m.Point)
}

// isNode: m is a systemd inaccessible node at p, or a dir node over an
// ancestor of p.
func (v *maskView) isNode(m mountRow, p string) bool {
	return m.Dev == v.run.Dev && slices.Contains(v.nodes, m.Root) && (m.Point == p || m.Root == v.nodes[0])
}

// wellFormed: unique ids, clean absolute points, and every root a clean
// absolute path or an nsfs root such as net:[4026532609].
func wellFormed(rows []mountRow) error {
	ids := map[int]bool{}
	for _, r := range rows {
		pathRoot := strings.HasPrefix(r.Root, "/")
		if ids[r.ID] || !clean(r.Point) || (pathRoot && !clean(r.Root)) || (!pathRoot && !nsfsRoot.MatchString(r.Root)) {
			return fmt.Errorf("mount row %d (%s at %s) is malformed or repeated", r.ID, r.Root, r.Point)
		}
		ids[r.ID] = true
	}
	return nil
}

func clean(p string) bool { return path.IsAbs(p) && path.Clean(p) == p }

// resolve walks rows from the one root through each prefix of p, taking the
// top of the stack at every mount point, and returns the mount p is in.
func resolve(rows []mountRow, p string) (mountRow, error) {
	var roots []mountRow
	for _, r := range rows {
		if r.Point == "/" && !slices.ContainsFunc(rows, func(x mountRow) bool { return x.ID == r.Parent }) {
			roots = append(roots, r)
		}
	}
	if len(roots) != 1 {
		return mountRow{}, fmt.Errorf("the table has %d root mounts, want 1", len(roots))
	}
	cur, err := top(rows, roots[0])
	for q := range prefixes(p) {
		if err != nil {
			break
		}
		kids := children(rows, cur.ID, q)
		switch len(kids) {
		case 0:
		case 1:
			cur, err = top(rows, kids[0])
		default:
			err = fmt.Errorf("%d mounts sit side by side at %s", len(kids), q)
		}
	}
	return cur, err
}

// top follows mounts stacked on m at its own point to the topmost.
func top(rows []mountRow, m mountRow) (mountRow, error) {
	for range rows {
		kids := children(rows, m.ID, m.Point)
		switch len(kids) {
		case 0:
			return m, nil
		case 1:
			m = kids[0]
		default:
			return m, fmt.Errorf("%d mounts sit side by side at %s", len(kids), m.Point)
		}
	}
	return m, fmt.Errorf("the stack at %s does not end", m.Point)
}

func children(rows []mountRow, parent int, point string) []mountRow {
	var out []mountRow
	for _, r := range rows {
		if r.Parent == parent && r.Point == point && r.ID != parent {
			out = append(out, r)
		}
	}
	return out
}

// prefixes yields /a, /a/b, /a/b/c for /a/b/c.
func prefixes(p string) func(func(string) bool) {
	return func(yield func(string) bool) {
		for i := 1; i <= len(p); i++ {
			if (i == len(p) || p[i] == '/') && !yield(p[:i]) {
				return
			}
		}
	}
}
