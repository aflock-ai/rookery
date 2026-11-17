// jade:ring local
// Copyright 2026 The Rookery Contributors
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

package commandrun

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/stretchr/testify/require"
)

// withColumns rewrites a companion's writeSpans to n columns: every row cut
// to its first n, or padded with zeros, and _meta.writeSpanColumns to match.
func withColumns(t *testing.T, companion []byte, n int) []byte {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(companion))
	dec.UseNumber()
	var body map[string]any
	require.NoError(t, dec.Decode(&body))
	cols := make([]any, n)
	for i := range cols {
		cols[i] = "pad"
		if i < len(v02WriteSpanColumns) {
			cols[i] = v02WriteSpanColumns[i]
		}
	}
	body["_meta"].(map[string]any)["writeSpanColumns"] = cols
	rows := 0
	for _, p := range body["processes"].([]any) {
		spans, _ := p.(map[string]any)["writeSpans"].([]any)
		for i, s := range spans {
			row := s.([]any)
			for len(row) < n {
				row = append(row, json.Number("0"))
			}
			spans[i] = row[:n]
			rows++
		}
	}
	require.Positive(t, rows, "the companion carries no writeSpans, so this rewrite proves nothing")
	out, err := json.Marshal(body)
	require.NoError(t, err)
	return out
}

// hydrateBody signs a skeleton over body the way the producer would, and
// hydrates body against it, so only the companion's own decoding decides.
func hydrateBody(t *testing.T, body []byte) (*CommandRun, error) {
	t.Helper()
	p, err := decodeTraceBody(body)
	if err != nil {
		return nil, err
	}
	skeleton, _, err := MarshalV02WithSections(skeletonBuild(p, body, skeletonCompat))
	require.NoError(t, err)
	view, err := decodeSkeleton(t, skeleton).HydrateTrace(body)
	if err != nil {
		return nil, err
	}
	return view.(*CommandRun), nil
}

func spanOf(run *CommandRun, id fileID) (writeSpan, bool) {
	for i := range run.Processes {
		if s, ok := run.Processes[i].writeSpans[id]; ok {
			return s, true
		}
	}
	return writeSpan{}, false
}

// A companion's write spans hydrate in both forms a cilock has signed: the
// seven columns (with created) and the six from before it, which reads as
// created 0. cilock 3e8aa0db95 wrote seven, a reader that took only six
// refused the trace ("write span has 7 columns, not 6"), and the vhclimb
// scorer could not judge 9 of 12 training binaries. Revert the decoder to
// either one form and a case here fails; five and eight columns stay refused.
func TestHydrateTakesSixAndSevenColumnWriteSpans(t *testing.T) {
	created := fileID{dev: 1, ino: 7, gen: 9}
	mapped := fileID{dev: 1, ino: 8, gen: 3}
	rc := syntheticTrace(300, 40, 0, "")
	rc.writeSpansComplete = true
	rc.traceOriginNs = 1_000_000
	rc.Processes[0].noteWriteSpanCreated(created, 1_000_200, false, true)
	rc.Processes[0].noteWriteSpan(created, 1_000_250, false)
	rc.Processes[1].noteWriteSpan(mapped, 1_000_300, true)
	rc.traceSplitThreshold = 1024
	require.NoError(t, rc.splitTraceIfLarge())
	require.NotNil(t, rc.traceOut, "the trace must split, or no companion is hydrated")
	skeleton, companion := marshalled(t, rc), marshalled(t, rc.Companions()[0])
	require.Contains(t, string(companion), `[1,7,9,200,250,0,1]`, "the producer writes the seven columns")

	view, err := decodeSkeleton(t, skeleton).HydrateTrace(companion)
	require.NoError(t, err, "the producer's own seven-column companion")
	run := view.(*CommandRun)
	s, ok := spanOf(run, created)
	require.True(t, ok)
	require.Equal(t, writeSpan{first: 200, last: 250, created: true}, s, "created survives hydration")

	for _, n := range []int{7, 6} {
		run, err := hydrateBody(t, withColumns(t, companion, n))
		require.NoError(t, err, "%d columns", n)
		require.True(t, run.writeSpansComplete, "%d columns: the span inventory stays complete", n)
		s, ok := spanOf(run, created)
		require.True(t, ok, "%d columns", n)
		require.Equal(t, n == 7, s.created, "%d columns: created is read from the seventh column, and 0 without one", n)
		m, ok := spanOf(run, mapped)
		require.True(t, ok, "%d columns", n)
		require.Equal(t, writeSpan{first: 300, last: 300, mapped: true}, m, "%d columns", n)
	}

	for _, n := range []int{5, 8} {
		_, err := hydrateBody(t, withColumns(t, companion, n))
		require.Error(t, err, "%d columns must be refused", n)
		require.Contains(t, err.Error(), "columns", "%d columns", n)
	}

	// Through the real refusal path too: the six-column body is not the
	// companion this skeleton signed, and is refused for that alone.
	_, err = decodeSkeleton(t, skeleton).HydrateTrace(withColumns(t, companion, 6))
	require.ErrorIs(t, err, attestation.ErrTraceMismatch)
}
