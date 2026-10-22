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
	"slices"
	"strings"
)

// checkMounts is B4m (#14255). A bind directive is a path name and systemd
// chases its symlinks, so B4m judges the agent's kernel mount table, by
// device and root, never by name. B5 (checkMasked) shows each denied path is
// masked where it sits; B4m shows no other row reaches the same host object.
// For each denied real path r, with c the host mount r is in and
// F = c.root + (r - c.point), every agent row fails that, hidden or not:
//
//   - is on the dev of a host mount at or below r (other than c);
//   - is on c's dev with a root that is not a path (an nsfs root);
//   - is on c's dev with a root at or below F;
//   - is on c's dev with a root above F whose alias of r is not masked by a
//     systemd node stacked on that row's own subtree (maskedUnder).
//
// A systemd inaccessible node is an empty mode-0 inode, so it is no exposure.
// Then the workspace bind must sit at the workspace path itself: a bind that
// systemd placed elsewhere followed a symlink.
func checkMounts(f *failures, lb LaunchBoundary) {
	v, why := newMaskView(lb.Mounts, lb.Session.MainPID)
	if v == nil {
		f.add(CheckMounts, "the agent's mount table cannot be judged: %s", why)
		return
	}
	for _, d := range lb.Mounts.DeniedReal {
		if !clean(d.Real) {
			f.add(CheckMounts, "denied path %s resolves to %q, not a clean absolute path", d.Path, d.Real)
			continue
		}
		c, err := resolve(v.host, d.Real)
		if err != nil {
			f.add(CheckMounts, "denied path %s (%s) has no host cover: %v", d.Path, d.Real, err)
			continue
		}
		obj := path.Join(c.Root, strings.TrimPrefix(d.Real, c.Point))
		for _, a := range v.agent {
			if why := v.exposes(a, c, d.Real, obj); why != "" {
				f.add(CheckMounts, "agent mount %d (dev %s, root %s, at %s) %s denied path %s", a.ID, a.Dev, a.Root, a.Point, why, d.Path)
			}
		}
	}
	for _, ws := range workspaces(lb.Profile) {
		if !slices.ContainsFunc(v.agent, func(a mountRow) bool { return a.Point == ws }) {
			f.add(CheckMounts, "no agent mount sits at the workspace %s: systemd placed the bind elsewhere", ws)
		}
	}
}

// exposes says how agent row a reaches the host object obj of the denied
// real path real, whose host cover is c, or "" when it does not.
func (v *maskView) exposes(a, c mountRow, real, obj string) string {
	if a.Dev == v.run.Dev && slices.Contains(v.nodes, a.Root) {
		return ""
	}
	for _, h := range v.host {
		if h.ID != c.ID && h.Dev == a.Dev && under(h.Point, real) {
			return "is on the dev of host mount " + h.Point + ", at or below"
		}
	}
	switch {
	case a.Dev != c.Dev:
		return ""
	case !strings.HasPrefix(a.Root, "/"):
		return "has a non-path root on the cover dev of"
	case under(a.Root, obj):
		return "exposes the host object of"
	case under(obj, a.Root):
		alias := path.Join(a.Point, strings.TrimPrefix(obj, a.Root))
		if ok, why := v.maskedUnder(a, alias); !ok {
			return "exposes, at " + alias + " (" + why + "),"
		}
	}
	return ""
}

// maskedUnder judges row a's own subtree, not what the agent sees from the
// root: it walks from a (never up through a mount stacked over a, which hides
// a but leaves it in the table) along alias, taking the top of the stack at
// each point, and requires a systemd node there. A row that a later mount
// hides is judged by the masks on it, so a hidden exposure still fails.
func (v *maskView) maskedUnder(a mountRow, alias string) (bool, string) {
	cur := a
	for q := range prefixes(alias) {
		if len(q) <= len(a.Point) {
			continue
		}
		switch kids := children(v.agent, cur.ID, q); len(kids) {
		case 0:
		case 1:
			next, err := top(v.agent, kids[0])
			if err != nil {
				return false, err.Error()
			}
			cur = next
		default:
			return false, fmt.Sprintf("%d mounts sit side by side at %s", len(kids), q)
		}
	}
	if v.isNode(cur, alias) {
		return true, ""
	}
	return false, fmt.Sprintf("under mount %d it reaches mount %d (dev %s, root %s, at %s), not a systemd inaccessible node", a.ID, cur.ID, cur.Dev, cur.Root, cur.Point)
}

// under: p is base or below it.
func under(p, base string) bool {
	return p == base || base == "/" || strings.HasPrefix(p, base+"/")
}

// workspaces are the profile's ReadWritePaths values (B4 allows one).
func workspaces(pr Profile) []string {
	var out []string
	for _, d := range pr.Dropins {
		for _, x := range d.Directives {
			if x.Section+"."+x.Key == keyRWPaths {
				out = append(out, x.Value)
			}
		}
	}
	return out
}
