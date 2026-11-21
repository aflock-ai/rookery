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

// train-ebpf-6d (vhclimb, 2026-11-17) was traced by cilock 20d24184796, the day
// before #20959 widened skeletonCompat. Its nine v0.3 skeletons keep the capture
// writers' flags and the ptrace gap counters, and every one was refused ("the
// skeleton is not the one its companion produces"), so nine of twelve binaries
// went unscored on every hourly tick. A verifier must read what a released
// cilock signed.
func legacySkeleton(t *testing.T, rc *CommandRun) []byte {
	t.Helper()
	p, err := decodeTraceBody(rc.traceOut.body)
	require.NoError(t, err)
	sk, _, err := MarshalV02WithSections(skeletonBuild(p, rc.traceOut.body, skeletonCompatBefore20959))
	require.NoError(t, err)
	return sk
}

func TestSkeletonSignedBeforeTheWidenedCompatShapeHydrates(t *testing.T) {
	rc := newestFieldsRun(t, false)
	sk := legacySkeleton(t, rc)
	require.NotEqual(t, string(rc.traceOut.skeleton), string(sk), "the shapes must differ or this proves nothing")
	for _, kept := range []string{`"receiptsObserved"`, `"memoryAccessObserved"`, `"ptraceFilesReceived"`, `"endpointSecurity"`} {
		require.Contains(t, string(sk), kept)
	}
	for _, absent := range []string{`"closeWrites"`, `"writeSpanColumns"`, `"productsDeletedBeforeEnd"`, `"fanotifyOnly":`} {
		require.NotContains(t, string(sk), absent, "the older shape already left these out")
	}
	hydrated, err := decodeSkeleton(t, sk).HydrateTrace(rc.traceOut.body)
	require.NoError(t, err)
	require.True(t, hydrated.(*CommandRun).Summary.Diagnostics.Capture.Writers.ReceiptsObserved)
}

// An older shape is another shape to compare against, never leniency: any key
// the signer added, dropped or changed still refuses.
func TestLegacySkeletonShapeStillRefusesAnyOtherClaim(t *testing.T) {
	rc := newestFieldsRun(t, false)
	for name, edit := range map[string]func(m map[string]any){
		"closeWrites back":   func(m map[string]any) { m["closeWrites"] = []any{} },
		"deleted paths back": func(m map[string]any) { diag(m)["productsDeletedPaths"] = []any{"/x"} },
		"receipts flipped": func(m map[string]any) {
			diag(m)["capture"].(map[string]any)["writers"].(map[string]any)["receiptsObserved"] = false
		},
		"files received added": func(m map[string]any) {
			diag(m)["capture"].(map[string]any)["writers"].(map[string]any)["filesReceived"] = 9
		},
		"ptrace gap dropped": func(m map[string]any) { delete(diag(m), "ptraceFilesReceived") },
		"unknown key":        func(m map[string]any) { m["summary"].(map[string]any)["invented"] = 1 },
	} {
		var m map[string]any
		require.NoError(t, json.Unmarshal(legacySkeleton(t, rc), &m))
		edit(m)
		raw, err := json.Marshal(m)
		require.NoError(t, err)
		d := newSkeletonDecoder()
		require.NoError(t, json.Unmarshal(raw, d), name)
		_, err = d.HydrateTrace(rc.traceOut.body)
		require.Truef(t, errors.Is(err, attestation.ErrTraceMismatch), "%s was hydrated (err %v)", name, err)
	}
}

func diag(m map[string]any) map[string]any {
	return m["summary"].(map[string]any)["diagnostics"].(map[string]any)
}
