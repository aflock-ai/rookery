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

package nodereadback

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

// Mounts reports the agent's mount table as raw rows for the verifier (B4m,
// F1d): launch-boundary/v6's table, each agent row with its fstype and every
// host dev. The host table is read before the agent's (hostBefore) and after
// it (host, which the cover is built from), and host_devs is the union of
// both, so a host mount unmounted between the reads is still listed. A read
// error on any table is unavailable; bytes that do not parse, a host tree the
// cover walk cannot resolve, or a table past its cap is failed. Neither
// carries a row: a table is never truncated to fit. The pid names the
// process the read targeted, so a pid below 1 is no boundary at all: an
// error, which the caller turns into a refusal.
func Mounts(pid int, agent, hostBefore, host []byte, agentErr, hostErr error, realPaths []nodeevidence.DeniedReal) (nodeevidence.MountsV6, error) {
	if pid < 1 {
		return nodeevidence.MountsV6{}, fmt.Errorf("mount readback targeted pid %d", pid)
	}
	return mounts(pid, agent, hostBefore, host, agentErr, hostErr, realPaths), nil
}

func mounts(pid int, agent, hostBefore, host []byte, agentErr, hostErr error, realPaths []nodeevidence.DeniedReal) nodeevidence.MountsV6 {
	if agentErr != nil || hostErr != nil {
		return noMounts(pid, Unavailable)
	}
	am, err := ParseMountinfo(agent)
	if err != nil {
		return noMounts(pid, Failed)
	}
	hb, err := ParseMountinfo(hostBefore)
	if err != nil {
		return noMounts(pid, Failed)
	}
	hm, err := ParseMountinfo(host)
	if err != nil {
		return noMounts(pid, Failed)
	}
	cover, ok := hostCover(hm, realPaths)
	devs := hostDevs(hb, hm)
	if !ok || len(am) > nodeevidence.MaxAgentMounts || len(cover) > nodeevidence.MaxAgentMounts || len(devs) > nodeevidence.MaxHostDevs {
		return noMounts(pid, Failed)
	}
	out := noMounts(pid, Observed)
	out.AgentSHA256, out.HostSHA256 = sha256Hex(agent), sha256Hex(host)
	for _, m := range am {
		out.Agent = append(out.Agent, nodeevidence.AgentMountV6{ID: m.ID, Parent: m.Parent, Dev: m.Dev, Root: m.Root, Point: m.Point, FSType: m.FSType})
	}
	out.HostCover = cover
	out.DeniedReal = append(out.DeniedReal, realPaths...)
	out.HostDevs = devs
	return out
}

// hostDevs is every distinct dev in the given host tables, sorted.
func hostDevs(tables ...[]Mount) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, t := range tables {
		for _, m := range t {
			if !seen[m.Dev] {
				seen[m.Dev] = true
				out = append(out, m.Dev)
			}
		}
	}
	sort.Strings(out)
	return out
}

func noMounts(pid int, status string) nodeevidence.MountsV6 {
	return nodeevidence.MountsV6{
		Status: status, Source: srcMountinfo, PID: pid,
		Agent: []nodeevidence.AgentMountV6{}, HostCover: []nodeevidence.HostMount{}, DeniedReal: []nodeevidence.DeniedReal{},
		HostDevs: []string{},
	}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// hostCover is, for each real path, the host root and every mount stacked at
// "/" and at each prefix of the path on the walk from it, plus every mount at
// or below the path; once each, in table order. False when a real path is not
// clean and absolute or the walk cannot resolve the tree.
func hostCover(host []Mount, realPaths []nodeevidence.DeniedReal) ([]nodeevidence.HostMount, bool) {
	keep := map[int]bool{}
	byID := make(map[int]Mount, len(host))
	for _, m := range host {
		byID[m.ID] = m
	}
	for _, d := range realPaths {
		if !cleanAbs(d.Real) || !coverChain(host, byID, d.Real, keep) {
			return nil, false
		}
		for _, m := range host {
			if d.Real == "/" || m.Point == d.Real || strings.HasPrefix(m.Point, d.Real+"/") {
				keep[m.ID] = true
			}
		}
	}
	out := []nodeevidence.HostMount{}
	for _, m := range host {
		if keep[m.ID] {
			out = append(out, nodeevidence.HostMount{ID: m.ID, Parent: m.Parent, Dev: m.Dev, Root: m.Root, Point: m.Point, FSType: m.FSType})
		}
	}
	return out, true
}

// coverChain marks the root and every mount climbed at each prefix of path.
func coverChain(host []Mount, byID map[int]Mount, path string, keep map[int]bool) bool {
	cur, ok := root(host)
	if !ok {
		return false
	}
	keep[cur.ID] = true
	for _, p := range prefixes(path) {
		t, ok := top(host, cur, p)
		if !ok {
			return false
		}
		for x := t; x.ID != cur.ID; x = byID[x.Parent] {
			keep[x.ID] = true
		}
		cur = t
	}
	return true
}

// prefixes of a clean absolute path, "/" first and the path itself last.
func prefixes(path string) []string {
	out := []string{"/"}
	for i := 1; i < len(path); i++ {
		if path[i] == '/' {
			out = append(out, path[:i])
		}
	}
	if path != "/" {
		out = append(out, path)
	}
	return out
}

// root is the one mount whose parent is not in the table; it must be at "/".
func root(mounts []Mount) (Mount, bool) {
	ids := make(map[int]bool, len(mounts))
	for _, m := range mounts {
		ids[m.ID] = true
	}
	var roots []Mount
	for _, m := range mounts {
		if !ids[m.Parent] {
			roots = append(roots, m)
		}
	}
	if len(roots) != 1 || roots[0].Point != "/" {
		return Mount{}, false
	}
	return roots[0], true
}

// top climbs the stack mounted on point over cur and returns its top. Two
// children of one mount on one point make the table ambiguous.
func top(mounts []Mount, cur Mount, point string) (Mount, bool) {
	for {
		kids, next := 0, cur
		for _, m := range mounts {
			if m.Parent == cur.ID && m.Point == point {
				kids, next = kids+1, m
			}
		}
		switch kids {
		case 0:
			return cur, true
		case 1:
			cur = next
		default:
			return Mount{}, false
		}
	}
}
