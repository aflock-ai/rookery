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
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/stretchr/testify/require"
)

// Nightly rehearsal 43570987847: the release gate is judged by the pinned GA
// cilock (deploy/dist/release-verifier.json), which rebuilds the skeleton from
// the companion and refuses one that carries a field it does not know
// ("the skeleton is not the one its companion produces"). Fields added to the
// skeleton after that GA (#19465, #19570, #19561, #19711) therefore stay out of
// the skeleton by default (skeletonCompat) and are signed only on opt in.

// newestFieldsRun is eBPFShapedRun with every field a skeleton gained after
// cilock 4.10.0 set, so the shapes differ in all of them.
func newestFieldsRun(t *testing.T, next bool) *CommandRun {
	t.Helper()
	rc := syntheticTrace(300, 40, 0, "")
	rc.Summary = &TraceSummary{CaptureMode: "ebpf", TraceModeDetail: "ebpf+fanotify"}
	rc.Summary.FanotifyOnlyDigests = map[string]string{"/root/go/pkg/mod/x/a.go": "ab", "/root/go/pkg/mod/x/b.go": "cd"}
	rc.Summary.Diagnostics.ProductsDeletedBeforeEnd = 2
	rc.Summary.Diagnostics.ProductsDeletedObserved = 1
	rc.Summary.Diagnostics.ProductsDeletedPaths = []string{"/tmp/gone"}
	// release-fanout 44173941360 (v4.11.0-rc.1): the pinned 4.10.0 refused every
	// artifact because these reached the default skeleton.
	rc.Summary.Diagnostics.PtraceFilesReceived = 1
	rc.Summary.Diagnostics.PtraceMemoryCrossProcess = 1
	rc.Summary.Diagnostics.PtraceSetIDBrokered = 1
	rc.Summary.Diagnostics.ES = &ESTraceDiagnostics{}
	rc.Summary.Diagnostics.Capture = &CaptureDiagnostics{Writers: &WritersDiagnostics{
		FilesReceived: 1, ReceiptsObserved: true, MemoryCrossProcess: 1, MemoryAccessObserved: true,
		RaceEventsObserved: true, RaceBuild: 1, RaceEvents: []WriterRaceEvent{{Dev: 1, Ino: 2, Gen: 3, Racers: "build"}},
	}}
	// Release rehearsal 48017106698 (#25439): the pinned 4.10.0 refused every
	// split build because _meta.resources reached the default skeleton.
	rc.resources = &V02Resources{V: 1, WallMs: 7, Machine: &V02Machine{OS: "linux", Arch: "amd64", CPUs: 4}}
	fork := true
	rc.host = &V02Host{Tracer: &V02HostTracer{Backend: "ptrace", Privilege: &V02HostTracerPrivilege{
		Source: "file-capabilities", Retained: &[]string{"CAP_SYS_PTRACE"}, ForkThreadDropped: &fork}}}
	rc.Summary.Diagnostics.PtraceSeccomp = "filter"
	rc.Summary.Diagnostics.LookupsObserved = []string{LookupKindProbe}
	rc.Summary.Diagnostics.LookupsLost = 1
	rc.Summary.Diagnostics.PtraceOpenat2Refused = 1
	rc.Summary.Diagnostics.EBPFDescendantsKilled = 1
	rc.Summary.Diagnostics.ProductsAllExcludedAsCache = true
	rc.closeWrites = []closeWriteRecord{{path: "/tmp/build/out", dev: 1, ino: 2, gen: 3, startNs: 4, endNs: 5, hasDigest: true}}
	rc.traceSplitThreshold = 1024
	rc.traceSkeletonNext = next
	require.NoError(t, rc.splitTraceIfLarge())
	require.NotNil(t, rc.traceOut, "the run must split or this test proves nothing")
	return rc
}

func TestDefaultSkeletonOmitsTheFieldsAddedAfterTheReleasedVerifier(t *testing.T) {
	rc := newestFieldsRun(t, false)
	sk := string(rc.traceOut.skeleton)
	for _, absent := range []string{`"closeWrites"`, `"writeSpanColumns"`, `"productsDeletedBeforeEnd"`, `"productsDeletedObserved"`, `"productsDeletedPaths"`, `"fanotifyOnly":`,
		`"ptraceFilesReceived"`, `"ptraceMemoryCrossProcess"`, `"ptraceSetIdBrokered"`, `"endpointSecurity"`,
		`"filesReceived"`, `"receiptsObserved"`, `"memoryCrossProcess"`, `"memoryAccessObserved"`,
		`"raceEvents"`, `"raceEventsObserved"`, `"raceBuild"`,
		`"resources"`, `"forkThreadDropped"`, `"retained"`, `"ptraceSeccomp"`, `"lookupsObserved"`, `"lookupsLost"`,
		`"ptraceOpenat2Refused"`, `"ebpfDescendantsKilled"`, `"productsAllExcludedAsCache"`} {
		require.NotContains(t, sk, absent, "the default skeleton is the shape the released verifier reads")
	}
	require.Contains(t, sk, `"fanotifyOnlyDigests"`, "the map stays in the skeleton, where the released verifier looks for it")
	// Left out of the skeleton, kept in the companion a policy reads.
	body := string(rc.traceOut.body)
	require.Contains(t, body, `"closeWrites"`)
	require.Contains(t, body, `"productsDeletedBeforeEnd"`)
	require.Contains(t, body, `"fanotifyOnlyDigests"`)
	require.Contains(t, body, `"raceEvents"`, "the race events stay in the companion a policy reads")
	require.Contains(t, body, `"resources"`, "the resources stay in the companion a policy reads")
	require.Contains(t, body, `"forkThreadDropped":true`)
	require.Contains(t, sk, `"privilege":{`, "the privilege record 4.10.0 knows stays in the skeleton")

	hydrated, err := decodeSkeleton(t, rc.traceOut.skeleton).HydrateTrace(rc.traceOut.body)
	require.NoError(t, err)
	got := hydrated.(*CommandRun)
	require.Equal(t, rc.Summary.FanotifyOnlyDigests, got.Summary.FanotifyOnlyDigests)
	require.Equal(t, uint64(2), got.Summary.Diagnostics.ProductsDeletedBeforeEnd, "the companion's value reaches the policy")
	require.Equal(t, uint64(1), got.Summary.Diagnostics.PtraceFilesReceived, "a gap counter left out of the skeleton still reaches the policy")
	require.NotNil(t, got.Summary.Diagnostics.ES)
	require.True(t, got.Summary.Diagnostics.Capture.Writers.ReceiptsObserved)
	require.Equal(t, rc.Summary.Diagnostics.Capture.Writers.RaceEvents, got.Summary.Diagnostics.Capture.Writers.RaceEvents, "the companion's race events reach the policy")
	require.True(t, rc.Summary.Diagnostics.Capture.Writers.ReceiptsObserved, "building the skeleton must not edit the run's own summary")
	require.Equal(t, rc.resources, got.resources, "the companion's resources reach the policy")
	require.Equal(t, "filter", got.Summary.Diagnostics.PtraceSeccomp)
	require.NotNil(t, rc.host.Tracer.Privilege.ForkThreadDropped, "building the skeleton must not edit the run's own host record")
	require.Equal(t, "filter", rc.Summary.Diagnostics.PtraceSeccomp, "building the skeleton must not edit the run's own summary")
}

func TestOptedInSkeletonCarriesTheNewestFieldsAndStillHydrates(t *testing.T) {
	rc := newestFieldsRun(t, true)
	sk := string(rc.traceOut.skeleton)
	for _, present := range []string{`"closeWrites"`, `"productsDeletedBeforeEnd"`, `"fanotifyOnly":`} {
		require.Contains(t, sk, present)
	}
	require.NotContains(t, sk, `"fanotifyOnlyDigests"`)
	_, err := decodeSkeleton(t, rc.traceOut.skeleton).HydrateTrace(rc.traceOut.body)
	require.NoError(t, err)
}

func TestSkeletonShapeIsChosenByTheEnvironmentSwitch(t *testing.T) {
	t.Setenv(TraceSkeletonNextEnv, "1")
	require.True(t, New().traceSkeletonNext)
	t.Setenv(TraceSkeletonNextEnv, "")
	require.False(t, New().traceSkeletonNext, "off unless asked")
	require.True(t, New(WithTraceSkeletonNext(true)).traceSkeletonNext)
}

// The default shape is not a place to slip a claim in: a field the shape leaves
// out, put back by hand, is a second claim under one signature.
func TestDefaultSkeletonWithTheNewestFieldsPutBackIsRefused(t *testing.T) {
	rc := newestFieldsRun(t, false)
	for name, put := range map[string]func(m map[string]any){
		"closeWrites":      func(m map[string]any) { m["closeWrites"] = []any{} },
		"writeSpanColumns": func(m map[string]any) { m["_meta"].(map[string]any)["writeSpanColumns"] = []any{"dev"} },
		"fanotifyOnly":     func(m map[string]any) { m["_meta"].(map[string]any)["trace"].(map[string]any)["fanotifyOnly"] = 2 },
		"ptraceFilesReceived": func(m map[string]any) {
			m["summary"].(map[string]any)["diagnostics"].(map[string]any)["ptraceFilesReceived"] = 1
		},
	} {
		var m map[string]any
		require.NoError(t, json.Unmarshal(rc.traceOut.skeleton, &m))
		put(m)
		raw, err := json.Marshal(m)
		require.NoError(t, err)
		d := newSkeletonDecoder()
		if err := json.Unmarshal(raw, d); err != nil {
			continue
		}
		_, err = d.HydrateTrace(rc.traceOut.body)
		require.Truef(t, errors.Is(err, attestation.ErrTraceMismatch), "%s was hydrated (err %v)", name, err)
	}
}
