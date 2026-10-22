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

// Package spiffeid holds the SPIFFE ID shape checks every principal
// classifier shares, with no dependency beyond the standard library, so the
// edge Worker's wasm build (jade/factory/edge/git) can use the same code as
// the platform and cilock (docs/design/planned/alps2-node-spiffe.md 3.4).
package spiffeid

import (
	"net/url"
	"strings"
)

const (
	segTenant = "tenant"
	segNode   = "node"
)

// LooksLikeNode is the broad half of "broad detection, narrow validation":
// true when u's path has the node shape's skeleton (tenant/<any>/node/... or
// node/... at the root) at ANY point of reading it, in every reading of the
// URI (decoded, raw, escaped, opaque), at every percent-decoding depth,
// case-folded. "Any point" is the mechanism: the path is walked one segment
// at a time, resolving "." and ".." as a resolver would, and the skeleton is
// checked after every step, as written and as resolved so far. A prefix that
// a later "..", or an earlier "." mixed with one, would erase is caught the
// moment it is formed (#14691 rounds 1 and 2:
// /tenant/<t>/./node/<n>/../../agent/<a> resolves to an agent path). Every
// classifier asks this first, and a URI it flags is either exactly
// ParseNodeSPIFFEID's shape or refused, never an agent or a workload. It is
// anchored on the tenant skeleton, not on any "node" segment, so a workload
// path that merely contains the word (a repository called node) is not a node.
//
// Only a spiffe: URI can be a node (#14748 round 1): an https workload path
// such as https://github.com/node/repo/... is not a SPIFFE ID, and node
// detection never looks at it. url.Parse lowercases the scheme, so SPIFFE:
// and Spiffe: are spiffe here too.
func LooksLikeNode(u *url.URL) bool {
	if u == nil || u.Scheme != "spiffe" {
		return false
	}
	for _, p := range []string{u.Path, u.RawPath, u.Opaque, u.EscapedPath()} {
		for range 4 {
			if walkFindsNodeSkeleton(p) {
				return true
			}
			d, err := url.PathUnescape(p)
			if err != nil || d == p {
				break
			}
			p = d
		}
	}
	return false
}

// walkFindsNodeSkeleton reads p segment by segment, keeping two views: the
// segments as written (empty ones skipped, dot segments kept) and the path
// resolved so far (".", "" skipped, ".." pops). It reports whether either
// view held the node skeleton after any step.
func walkFindsNodeSkeleton(p string) bool {
	var written, resolved []string
	for _, seg := range strings.Split(strings.ToLower(p), "/") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		written = append(written, seg)
		switch seg {
		case ".":
		case "..":
			if len(resolved) > 0 {
				resolved = resolved[:len(resolved)-1]
			}
		default:
			resolved = append(resolved, seg)
		}
		if isNodeSkeleton(written) || isNodeSkeleton(resolved) {
			return true
		}
	}
	return false
}

func isNodeSkeleton(segs []string) bool {
	return len(segs) > 0 && (segs[0] == segNode || (len(segs) >= 3 && segs[0] == segTenant && segs[2] == segNode))
}
