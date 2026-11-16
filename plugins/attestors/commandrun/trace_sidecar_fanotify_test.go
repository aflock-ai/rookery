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

// jade:ring local

package commandrun

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/stretchr/testify/require"
)

// eBPFShapedRun is a finished run the way a warm eBPF judge-api build records
// it: a modest process tree, and tens of thousands of paths fanotify hashed
// that no process open accounts for (27,977 on mint-hz-02, 4.3 MB as JSON).
func eBPFShapedRun(t *testing.T, fanotifyOnly int) *CommandRun {
	t.Helper()
	rc := syntheticTrace(300, 40, 0, "")
	rc.Summary = &TraceSummary{CaptureMode: "ebpf", TraceModeDetail: "ebpf+fanotify"}
	rc.Summary.FanotifyOnlyDigests = make(map[string]string, fanotifyOnly)
	for i := 0; i < fanotifyOnly; i++ {
		p := fmt.Sprintf("/root/go/pkg/mod/example.com/mod%05d/file.go", i)
		rc.Summary.FanotifyOnlyDigests[p] = strings.Repeat("ab", 32)
	}
	rc.traceSplitThreshold = 1024
	rc.traceSkeletonNext = true // these tests hold the newest shape; the default is skeletonCompat
	require.NoError(t, rc.splitTraceIfLarge())
	require.NotNil(t, rc.traceOut, "the run must split or this test proves nothing")
	return rc
}

// The skeleton is what rides the commit-keyed statement. It must not carry the
// map: that map alone filled the 4 MiB statement after the trace had moved.
func TestSkeletonLeavesTheFanotifyOnlyDigestsInTheCompanion(t *testing.T) {
	const n = 28000
	rc := eBPFShapedRun(t, n)
	skeleton, companion := rc.traceOut.skeleton, rc.traceOut.body

	require.Less(t, len(skeleton), 64<<10, "the skeleton goes in the commit-keyed statement")
	require.NotContains(t, string(skeleton), "fanotifyOnlyDigests")
	require.NotContains(t, string(skeleton), "/root/go/pkg/mod/")
	require.Contains(t, string(companion), "fanotifyOnlyDigests", "the companion carries every path")

	var meta struct {
		Meta struct {
			Trace *V02TraceRef `json:"trace"`
		} `json:"_meta"`
		Summary map[string]any `json:"summary"`
	}
	require.NoError(t, json.Unmarshal(skeleton, &meta))
	require.Equal(t, n, meta.Meta.Trace.FanotifyOnly, "the skeleton signs how many it left behind")
	require.Equal(t, "ebpf", meta.Summary["captureMode"], "the rest of the summary stays readable in the skeleton")

	// The run itself still holds its map after the split: the skeleton is a copy.
	require.Len(t, rc.Summary.FanotifyOnlyDigests, n)
}

// Reading the evidence back through the companion gives every path and digest.
func TestHydrationRestoresTheFanotifyOnlyDigests(t *testing.T) {
	const n = 2000
	rc := eBPFShapedRun(t, n)
	view, err := decodeSkeleton(t, rc.traceOut.skeleton).HydrateTrace(rc.traceOut.body)
	require.NoError(t, err)
	got := view.(*CommandRun).Summary
	require.NotNil(t, got)
	require.Equal(t, rc.Summary.FanotifyOnlyDigests, got.FanotifyOnlyDigests)
	require.Equal(t, "ebpf", got.CaptureMode)
}

// A skeleton that miscounts, hides the map, or puts the map back is a second
// claim under one signature, and is refused.
func TestSkeletonThatDisagreesAboutTheFanotifyOnlyDigestsIsRefused(t *testing.T) {
	rc := eBPFShapedRun(t, 500)
	skeleton, companion := rc.traceOut.skeleton, rc.traceOut.body

	edit := func(f func(m map[string]any)) []byte {
		var m map[string]any
		require.NoError(t, json.Unmarshal(skeleton, &m))
		f(m)
		out, err := json.Marshal(m)
		require.NoError(t, err)
		return out
	}
	trace := func(m map[string]any) map[string]any { return m["_meta"].(map[string]any)["trace"].(map[string]any) }

	forged := map[string][]byte{
		"count too high": edit(func(m map[string]any) { trace(m)["fanotifyOnly"] = 501 }),
		"count too low":  edit(func(m map[string]any) { trace(m)["fanotifyOnly"] = 499 }),
		"count hidden":   edit(func(m map[string]any) { delete(trace(m), "fanotifyOnly") }),
		"digests put back": edit(func(m map[string]any) {
			m["summary"].(map[string]any)["fanotifyOnlyDigests"] = map[string]string{"/x": "y"}
		}),
		"summary dropped":    edit(func(m map[string]any) { delete(m, "summary") }),
		"count with no body": edit(func(m map[string]any) { trace(m)["fanotifyOnly"] = 1; trace(m)["bytes"] = 1 }),
	}
	for name, raw := range forged {
		d := newSkeletonDecoder()
		if err := json.Unmarshal(raw, d); err != nil {
			continue // refused at decode
		}
		_, err := d.HydrateTrace(companion)
		require.Truef(t, errors.Is(err, attestation.ErrTraceMismatch), "%s was hydrated (err %v)", name, err)
	}

	d := newSkeletonDecoder()
	neg := edit(func(m map[string]any) { trace(m)["fanotifyOnly"] = -1 })
	require.Error(t, json.Unmarshal(neg, d), "a negative count is not a pointer")
}

// A v0.3 skeleton signed before the map moved keeps it inline and has no
// count. It must still verify: those envelopes are already in Archivista.
func TestSkeletonSignedBeforeTheMapMovedStillHydrates(t *testing.T) {
	rc := eBPFShapedRun(t, 300)
	body := rc.traceOut.body
	_, view, err := marshalTraceV02(rc.ToV02())
	require.NoError(t, err)
	legacy, _, err := MarshalV02WithSections(skeletonBuild(view, body, skeletonNextAttached))
	require.NoError(t, err)
	require.Contains(t, string(legacy), "fanotifyOnlyDigests", "the earlier shape keeps the map")
	require.NotContains(t, string(legacy), `"fanotifyOnly":`)

	hydrated, err := decodeSkeleton(t, legacy).HydrateTrace(body)
	require.NoError(t, err)
	require.Equal(t, rc.Summary.FanotifyOnlyDigests, hydrated.(*CommandRun).Summary.FanotifyOnlyDigests)
}
