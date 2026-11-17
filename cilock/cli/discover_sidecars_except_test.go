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

package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/fileinventory"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/stretchr/testify/require"
)

// discoverSidecarsExcept is discoverSidecars that never reads or decodes a
// candidate the caller already holds. `cilock verify` passes the evidence files
// with -a, finds each file's sidecar neighbours, and then skips every neighbour
// that is itself an -a argument (the loop `continue`s on explicitPaths): the
// decode of those, including a 125 MB trace envelope, was thrown away (4.5 s of a
// 37 s verify of the mvn200 case). The result for everything else is unchanged.
func sidecarDir(t *testing.T) (dir, main string) {
	t.Helper()
	dir = t.TempDir()
	main = filepath.Join(dir, "ev.json")
	writeEnvelope(t, main, map[string]any{"_type": intoto.StatementType, "predicateType": attestation.CollectionType, "predicate": map[string]any{}})
	writeEnvelope(t, main+"-inventory.json", map[string]any{"_type": intoto.StatementType, "predicateType": fileinventory.Type, "predicate": map[string]any{}})
	writeEnvelope(t, main+"-trace.json", map[string]any{"_type": intoto.StatementType, "predicateType": attestation.TraceCompanionTypeV02, "predicate": map[string]any{}})
	require.NoError(t, os.WriteFile(main+"-broken.json", []byte("this is not json"), 0o600))
	require.NoError(t, os.WriteFile(main+"-empty.json", []byte("{}"), 0o600))
	require.NoError(t, os.WriteFile(main+"-notes.txt", []byte("not a candidate: wrong suffix"), 0o600))
	require.NoError(t, os.Mkdir(main+"-dir.json", 0o700))
	writeEnvelope(t, filepath.Join(dir, "other.json"), map[string]any{"_type": intoto.StatementType, "predicateType": fileinventory.Type, "predicate": map[string]any{}})
	return dir, main
}

func pathsOf(found []sidecarSummary) []string {
	out := make([]string, 0, len(found))
	for _, s := range found {
		out = append(out, s.path)
	}
	return out
}

func rejectedPathsOf(rejected []sidecarReject) []string {
	out := make([]string, 0, len(rejected))
	for _, r := range rejected {
		out = append(out, r.path)
	}
	return out
}

func without(paths []string, skip map[string]bool) []string {
	out := []string{}
	for _, p := range paths {
		if !skip[p] {
			out = append(out, p)
		}
	}
	return out
}

// For any set of paths to skip, what is found and what is rejected is the full
// discovery's, minus exactly the skipped paths: nothing else changes, in
// content or in order. A nil or empty skip set is the full discovery.
func TestDiscoverSidecarsExceptIsTheFullDiscoveryMinusTheSkippedPaths(t *testing.T) {
	_, main := sidecarDir(t)
	full, err := discoverSidecarSet(main)
	require.NoError(t, err)
	require.Len(t, full.found, 2, "the inventory and the trace companion are valid sidecars")
	require.Len(t, full.rejected, 2, "the not-json file and the {} file are rejected, in the full discovery")

	inv, trace, broken, empty := main+"-inventory.json", main+"-trace.json", main+"-broken.json", main+"-empty.json"
	for name, skip := range map[string]map[string]bool{
		"nil":                         nil,
		"empty":                       {},
		"a valid one":                 {inv: true},
		"the other valid one":         {trace: true},
		"a malformed one":             {broken: true},
		"a valid and a malformed":     {inv: true, broken: true},
		"all of them":                 {inv: true, trace: true, broken: true, empty: true},
		"a path that is no candidate": {filepath.Join(filepath.Dir(main), "other.json"): true},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := discoverSidecarSetExcept(main, skip)
			require.NoError(t, err)
			require.Equal(t, without(pathsOf(full.found), skip), pathsOf(got.found))
			require.Equal(t, without(rejectedPathsOf(full.rejected), skip), rejectedPathsOf(got.rejected))
			// What is kept is the very summary the full discovery gives.
			for i, s := range got.found {
				var want sidecarSummary
				for _, f := range full.found {
					if f.path == s.path {
						want = f
					}
				}
				require.Equal(t, want.predicateType, s.predicateType, "found[%d]", i)
				require.Equal(t, want.name, s.name)
				require.Equal(t, want.signingKeyIDs, s.signingKeyIDs)
			}
			// The wrapper `verify` uses answers the same way.
			list, err := discoverSidecarsExcept(main, skip)
			require.NoError(t, err)
			require.Equal(t, pathsOf(got.found), pathsOf(list))
		})
	}
}

// A skipped candidate is not read at all: a malformed one, which the full
// discovery has to read and decode to reject, does not even appear as a reject.
// That is how the test sees "no decode" without a counter in the product code.
func TestSkippedCandidateIsNeverDecoded(t *testing.T) {
	_, main := sidecarDir(t)
	broken := main + "-broken.json"

	full, err := discoverSidecarSet(main)
	require.NoError(t, err)
	require.Contains(t, rejectedPathsOf(full.rejected), broken, "the full discovery decodes it and rejects it")

	skipped, err := discoverSidecarSetExcept(main, map[string]bool{broken: true})
	require.NoError(t, err)
	require.NotContains(t, rejectedPathsOf(skipped.rejected), broken, "the skipped candidate was decoded")
	require.NotContains(t, pathsOf(skipped.found), broken)

	// An oversized candidate is refused by the full discovery for its size (a stat,
	// no read); skipped, it is not even looked at.
	big := main + "-big.json"
	f, err := os.Create(big) //nolint:gosec // test fixture under t.TempDir
	require.NoError(t, err)
	require.NoError(t, f.Truncate(companionFileLimit+1))
	require.NoError(t, f.Close())
	fullBig, err := discoverSidecarSet(main)
	require.NoError(t, err)
	require.Contains(t, rejectedPathsOf(fullBig.rejected), big)
	skipBig, err := discoverSidecarSetExcept(main, map[string]bool{big: true})
	require.NoError(t, err)
	require.NotContains(t, rejectedPathsOf(skipBig.rejected), big)
}

// A skip entry matches the candidate by the very path verify's loop compares
// (the directory of the main file joined with the candidate's name), so a path
// that names it any other way (relative, unclean) does not skip it: it is
// decoded as before and the loop's own explicitPaths check then ignores it,
// exactly as it does today.
func TestSkipMatchesOnTheSamePathTheVerifyLoopCompares(t *testing.T) {
	_, main := sidecarDir(t)
	broken := main + "-broken.json"
	rel, err := filepath.Rel(mustGetwd(t), broken)
	require.NoError(t, err)
	got, err := discoverSidecarSetExcept(main, map[string]bool{rel: true, broken + "/": true})
	require.NoError(t, err)
	require.Contains(t, rejectedPathsOf(got.rejected), broken, "a path spelled differently does not skip it")
}

func mustGetwd(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	require.NoError(t, err)
	return wd
}
