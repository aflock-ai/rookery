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

// Package nix is the nix attestor. It records, for the Nix profile a step ran
// with, the profile's resolved store path, the closure behind it, and for every
// path in that closure the narHash RECOMPUTED from the bytes in the store next
// to the narHash Nix's database claims. It also records the sha256 of the
// commit's flake.lock and the trust settings of nix.conf.
//
// A store path name is a hash of how a path was built, not of what is in it
// (input-addressed paths), and the database that holds the narHashes is
// root-writable. Neither is evidence about content. The recomputed narHash is:
// it is the sha256 of the NAR serialization of the path as it is on disk now.
// Both values are recorded and a difference is a recorded fact, never an error.
//
// The attestor records facts and never a verdict: whether the closure is the
// approved one is for policy.
package nix

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/aflock-ai/rookery/attestation"
)

// openTool returns the store tool: the injected one, or the nix-store found on PATH.
func (a *Attestor) openTool(roots []string) storeTool {
	if a.tool != nil {
		return a.tool
	}
	look := a.nixStoreBin
	if look == nil {
		cands := a.binCandidates
		if cands == nil {
			cands = defaultNixStoreCandidates
		}
		look = func() (string, error) { return trustedNixStore(cands, a.store(), verifyNixStore) }
	}
	bin, err := look()
	if err != nil {
		a.gap("no trusted nix-store, so the closure of %s was not read: %v", strings.Join(roots, ", "), err)
		return nil
	}
	a.NixStore = binaryOf(bin)
	if a.nixStoreBin == nil && a.StoreDir == "" {
		// The binary was found at a fixed location and verified to lie under the store directory: evidence
		// of what the store directory is when the profile has not already established it.
		a.StoreDir = establishedStoreDir(bin, a.store())
	}
	return execTool{bin: bin}
}

// establishedStoreDir is storeDir when the verified binary lies under it, and nothing otherwise.
func establishedStoreDir(bin, storeDir string) string {
	if rest, ok := strings.CutPrefix(bin, storeDir+"/"); ok && rest != "" {
		return storeDir
	}
	return ""
}

// closurePaths lists the closure of roots, keeping only store paths. ok is false when a query failed. complete
// is false when the answer cannot be the whole closure: nothing came back, an entry was not a store path, or a
// root is not in its own closure. The paths that survive are still returned, for diagnosis.
func (a *Attestor) closurePaths(c context.Context, tool storeTool, roots []string) (paths []string, complete, ok bool) {
	var all []string
	for _, r := range roots {
		reqs, err := tool.Requisites(c, r)
		if err != nil {
			a.gap("closure of %s was not read: %v", r, err)
			return nil, false, false
		}
		all = append(all, reqs...)
	}
	complete = true
	var rejected []string
	for _, p := range sortedUnique(all) {
		if sp, isStore := storePathOf(a.store(), p); isStore {
			paths = append(paths, sp)
		} else {
			rejected = append(rejected, p)
		}
	}
	if len(rejected) > 0 {
		complete = false
		a.gap("%d closure entries are not store paths under %s and were not hashed (first: %s)", len(rejected), a.store(), strings.Join(rejected[:min(len(rejected), maxGapDetail)], ", "))
	}
	if len(paths) == 0 {
		complete = false
		a.gap("the closure query returned no paths for %s", strings.Join(roots, ", "))
	}
	have := make(map[string]bool, len(paths))
	for _, p := range paths {
		have[p] = true
	}
	for _, r := range roots {
		if !have[r] {
			complete = false
			a.gap("the closure of %s does not list its own root", r)
		}
	}
	return paths, complete, true
}

func (a *Attestor) readClosure(ctx *attestation.AttestationContext, roots []string) {
	tool := a.openTool(roots)
	if tool == nil {
		return
	}
	c := ctx.Context()

	if v, err := tool.Version(c); err != nil {
		a.gap("nix-store --version: %v", err)
	} else {
		a.NixVersion, _, _ = strings.Cut(v, "\n")
	}

	paths, complete, ok := a.closurePaths(c, tool, roots)
	if !ok {
		return
	}
	claimed := claimedHashes(c, tool, paths)

	opt := narOptions{caseHack: runtime.GOOS == "darwin"}
	if a.narOpt != nil {
		opt = *a.narOpt
	}
	workers := a.workers
	if workers <= 0 {
		workers = min(maxWorkers, runtime.NumCPU())
	}
	a.record(paths, claimed, hashPaths(paths, opt, workers), complete && !a.rootsIncomplete)
}

// record sets the closure entries and their totals from the database's claims and the recomputed hashes.
func (a *Attestor) record(paths, claimed []string, results []hashResult, complete bool) {
	a.Closure = make([]ClosurePath, 0, len(paths))
	failed, missing := 0, 0
	for i, p := range paths {
		e := ClosurePath{Path: p, NarHash: claimed[i]}
		if claimed[i] == "" {
			missing++
		}
		if r := results[i]; r.Err != nil {
			e.Error = r.Err.Error()
			failed++
		} else {
			e.NarHashRecomputed, e.NarSize = r.Hash, r.Size
			e.NarHashMismatch = e.NarHash != r.Hash
			a.NarBytes += r.Size
			if e.NarHashMismatch {
				a.NarHashMismatches++
			}
		}
		a.Closure = append(a.Closure, e)
	}
	a.ClosureCount = len(a.Closure)
	if missing > 0 {
		a.gap("the Nix database gave no narHash for %d closure paths", missing)
	}
	if failed > 0 {
		a.gap("%d closure paths could not be hashed from the store (see the error on each)", failed)
		return
	}
	if !complete {
		return
	}
	a.ClosureDigest = closureDigest(a.Closure)
}

// claimedHashes asks the database for each path's narHash, as hex, "" where it has none. One call answers a
// batch; when a batch fails (one path the database does not know fails the whole call) each of its paths is asked alone.
func claimedHashes(c context.Context, tool storeTool, paths []string) []string {
	out := make([]string, len(paths))
	fill := func(start int, lines []string) {
		for k, l := range lines {
			if h, err := parseNarHash(l); err == nil {
				out[start+k] = h
			}
		}
	}
	for start := 0; start < len(paths); start += hashBatch {
		end := min(start+hashBatch, len(paths))
		if lines, err := tool.Hashes(c, paths[start:end]); err == nil {
			fill(start, lines)
			continue
		}
		for i := start; i < end; i++ {
			if lines, err := tool.Hashes(c, paths[i:i+1]); err == nil {
				fill(i, lines)
			}
		}
	}
	return out
}

func binaryOf(path string) *Binary {
	b := &Binary{Path: path}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return b
	}
	f, err := os.Open(real) //nolint:gosec // G304: the nix-store binary found on PATH
	if err != nil {
		return b
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return b
	}
	b.SHA256 = hex.EncodeToString(h.Sum(nil))
	return b
}

// closureDigest is the sha256 of "<path> <recomputed hex>\n" for each entry in path order.
func closureDigest(entries []ClosurePath) string {
	es := append([]ClosurePath(nil), entries...)
	sort.Slice(es, func(i, j int) bool { return es[i].Path < es[j].Path })
	var b bytes.Buffer
	for _, e := range es {
		b.WriteString(e.Path)
		b.WriteByte(' ')
		b.WriteString(e.NarHashRecomputed)
		b.WriteByte('\n')
	}
	sum := sha256.Sum256(b.Bytes())
	return hex.EncodeToString(sum[:])
}
