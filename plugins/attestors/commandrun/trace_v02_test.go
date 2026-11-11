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

package commandrun

import (
	"bytes"
	"encoding/json"
	"math"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/santhosh-tekuri/jsonschema/v5"
	"github.com/stretchr/testify/require"
)

// writingTrace is a run whose processes write the way a go build does: many
// write(2) calls into a few files, one file rewritten under the same name
// after an unlink (a new inode), and a rename the matcher orders by time.
func writingTrace() *CommandRun {
	rc := syntheticTrace(3, 4, 0, "")
	w := func(path string, n int, ino uint64) FileWrite {
		return FileWrite{Path: path, Bytes: n, Timestamp: "2026-11-03T12:00:00.000000001Z", dev: 66305, ino: ino}
	}
	rc.Processes[0].FileOps = &FileActivity{
		Writes: []FileWrite{
			w("/cache/a-d", 4096, 11), w("/cache/a-d", 4096, 11), w("/cache/a-d", 100, 11),
			w("/work/out.tmp", 10, 12), w("/cache/a-d", 7, 13), // same name, new file
			{Path: "/work/mmap.out", Timestamp: "x"}, // a write intent: no size, no identity
		},
		Renames: []FileRename{{OldPath: "/work/out.tmp", NewPath: "/work/out", Timestamp: "2026-11-03T12:00:01Z"}},
		Deletes: []FileDelete{{Path: "/cache/a-d", Timestamp: "2026-11-03T12:00:00.5Z"}},
	}
	rc.Processes[2].FileOps = &FileActivity{Writes: []FileWrite{w("/cache/a-d", 1, 11)}}
	return rc
}

// splitV02 is the producer's split under v0.2: the body bytes as the
// companion signs them, and the skeleton that points at them.
func splitV02(t *testing.T, rc *CommandRun) (body, skeleton []byte) {
	t.Helper()
	raw, view, err := marshalTraceV02(rc.ToV02())
	require.NoError(t, err)
	body, err = json.Marshal(json.RawMessage(raw))
	require.NoError(t, err)
	skeleton, _, err = MarshalV02WithSections(skeletonOf(view, body))
	require.NoError(t, err)
	return body, skeleton
}

func TestTraceV02CoalescesWritesAndKeepsEveryFactReadersUse(t *testing.T) {
	rc := writingTrace()
	body, skeleton := splitV02(t, rc)

	view, err := decodeSkeleton(t, skeleton).HydrateTrace(body)
	require.NoError(t, err)
	got := view.(*CommandRun).Processes

	require.Equal(t, []FileWrite{
		{Path: "/cache/a-d", Bytes: 8292, dev: 66305, ino: 11, calls: 3},
		{Path: "/work/out.tmp", Bytes: 10, dev: 66305, ino: 12, calls: 1},
		{Path: "/cache/a-d", Bytes: 7, dev: 66305, ino: 13, calls: 1},
		{Path: "/work/mmap.out", calls: 1},
	}, got[0].FileOps.Writes, "one record per (path, file), every written name kept")
	require.Equal(t, rc.Processes[0].FileOps.Renames, got[0].FileOps.Renames, "renames keep their timestamps")
	require.Equal(t, rc.Processes[0].FileOps.Deletes, got[0].FileOps.Deletes)
	require.Equal(t, []FileWrite{{Path: "/cache/a-d", Bytes: 1, dev: 66305, ino: 11, calls: 1}}, got[2].FileOps.Writes)
	require.Nil(t, got[1].FileOps)
	for i := range got {
		require.Equal(t, rc.Processes[i].OpenedFiles, got[i].OpenedFiles)
	}

	// What policy reads is the re-marshalled v0.2: writes[].path is there.
	inline := string(marshalled(t, view))
	require.Contains(t, inline, `"writes":[{"path":"/cache/a-d","bytes":8292}`)

	// Re-encoding the hydrated run gives the signed body back, byte for byte.
	again, _ := splitV02(t, view.(*CommandRun))
	require.Equal(t, string(body), string(again))
}

// A reader that has not learned v0.2 must fail, not read the trace as one
// with no writes: an older HydrateTrace by the version, and a decoder of
// writes as objects (vhserve's parseCommandRun) by a decode error.
func TestTraceV02IsRefusedByReadersOfTheFirstVersion(t *testing.T) {
	body, _ := splitV02(t, writingTrace())

	var head struct {
		Meta struct {
			Version string `json:"version"`
		} `json:"_meta"`
	}
	require.NoError(t, json.Unmarshal(body, &head))
	require.NotEqual(t, "v0.2", head.Meta.Version, "the first-version HydrateTrace accepts only v0.2")

	var objects struct {
		Processes []struct {
			FileOps *struct {
				Writes []struct {
					Path string `json:"path"`
				} `json:"writes"`
			} `json:"fileOps"`
		} `json:"processes"`
	}
	require.Error(t, json.Unmarshal(body, &objects), "writes decoded as objects must fail")
}

func TestTraceV02HydrateRefusesEveryTamperedBody(t *testing.T) {
	body, skeleton := splitV02(t, writingTrace())
	firstBody, firstSkeleton := func() ([]byte, []byte) {
		// The first version as its producer signed it: the v0.2 document.
		v02 := writingTrace().ToV02()
		full, _, err := MarshalV02WithSections(v02)
		require.NoError(t, err)
		b, err := json.Marshal(json.RawMessage(full))
		require.NoError(t, err)
		skel, _, err := MarshalV02WithSections(skeletonOf(v02, b))
		require.NoError(t, err)
		return b, skel
	}()

	// The skeleton signs which shape its digest names: neither version reads
	// under the other's skeleton, even with the digest re-pointed.
	require.Contains(t, string(skeleton), `"type":"`+attestation.TraceCompanionTypeV02+`"`)
	require.NotContains(t, string(firstSkeleton), `"type":`)
	for name, pair := range map[string][2][]byte{
		"v0.2 body under a v0.1 skeleton": {firstSkeleton, body},
		"v0.1 body under a v0.2 skeleton": {skeleton, firstBody},
	} {
		var skel map[string]any
		require.NoError(t, json.Unmarshal(pair[0], &skel))
		ref := skel["_meta"].(map[string]any)["trace"].(map[string]any)
		ref["sha256"], ref["bytes"] = bodyDigest(pair[1]), len(pair[1])
		_, err := decodeSkeleton(t, mustJSON(t, skel)).HydrateTrace(pair[1])
		require.ErrorIs(t, err, attestation.ErrTraceMismatch, name)
	}

	// Each mutation is re-signed into a matching skeleton pointer, so only
	// the body's own content can refuse it.
	for name, edit := range map[string]func(string) string{
		"dangling path id":    func(s string) string { return strings.Replace(s, `"writes":[[`, `"writes":[[99999`+"9", 1) },
		"columns reordered":   func(s string) string { return strings.Replace(s, `"pathId","dev"`, `"dev","pathId"`, 1) },
		"three columns":       func(s string) string { return strings.Replace(s, `"writes":[[`, `"writes":[[1,2,3],[`, 1) },
		"a negative column":   func(s string) string { return strings.Replace(s, `"writes":[[`, `"writes":[[-1,0,0,1,0],[`, 1) },
		"a fractional column": func(s string) string { return strings.Replace(s, `"writes":[[`, `"writes":[[0,0,0,1.5,0],[`, 1) },
		"zero calls":          func(s string) string { return strings.Replace(s, `"writes":[[`, `"writes":[[0,0,0,0,0],[`, 1) },
		"a quoted column":     func(s string) string { return strings.Replace(s, `"writes":[[`, `"writes":[["0",0,0,1,0],[`, 1) },
		"object writes":       func(s string) string { return strings.Replace(s, `"writes":[[`, `"writes":[{"path":"/x"},[`, 1) },
		"unknown version":     func(s string) string { return strings.Replace(s, `"trace/v0.2"`, `"trace/v0.3"`, 1) },
	} {
		bad := []byte(edit(string(body)))
		require.NotEqual(t, string(body), string(bad), name)
		var skel map[string]any
		require.NoError(t, json.Unmarshal(skeleton, &skel))
		ref := skel["_meta"].(map[string]any)["trace"].(map[string]any)
		ref["sha256"], ref["bytes"] = bodyDigest(bad), len(bad)
		_, err := decodeSkeleton(t, mustJSON(t, skel)).HydrateTrace(bad)
		require.ErrorIs(t, err, attestation.ErrTraceMismatch, name)
	}
}

// An older tracer recorded writes of math.MaxInt bytes (73 in vulnhash-build's
// Packagist fixture, testdata/trace-detached.json). Summed per file they
// wrapped negative, and marshalTraceV02 refused its own body, so the run
// could not sign its split at all. The sum saturates at math.MaxInt: a total
// that large is "at least this much", never a wrapped or refused one. A
// negative count is no size, as a call of unknown size is.
func TestTraceV02WriteBytesSaturateInsteadOfWrapping(t *testing.T) {
	rc := syntheticTrace(1, 1, 0, "")
	w := func(n int) FileWrite {
		return FileWrite{Path: "/cache/x.zip", Bytes: n, Timestamp: "2026-11-04T12:00:00Z", dev: 1, ino: 2}
	}
	rc.Processes[0].FileOps = &FileActivity{Writes: []FileWrite{w(math.MaxInt), w(math.MaxInt), w(5), w(-1)}}
	body, skeleton := splitV02(t, rc)

	view, err := decodeSkeleton(t, skeleton).HydrateTrace(body)
	require.NoError(t, err)
	require.Equal(t, []FileWrite{{Path: "/cache/x.zip", Bytes: math.MaxInt, dev: 1, ino: 2, calls: 4}},
		view.(*CommandRun).Processes[0].FileOps.Writes)

	// Re-encoding the hydrated run gives the signed body back, byte for byte.
	again, _ := splitV02(t, view.(*CommandRun))
	require.Equal(t, string(body), string(again))
}

func TestTraceV02SchemaDescribesTheArrayForm(t *testing.T) {
	body, _ := splitV02(t, writingTrace())
	raw, err := json.Marshal(traceV02Schema())
	require.NoError(t, err)
	c := jsonschema.NewCompiler()
	require.NoError(t, c.AddResource("t.json", bytes.NewReader(raw)))
	schema, err := c.Compile("t.json")
	require.NoError(t, err)

	var doc any
	require.NoError(t, json.Unmarshal(body, &doc))
	require.NoError(t, schema.Validate(doc))

	var objects any
	require.NoError(t, json.Unmarshal([]byte(strings.Replace(string(body), `"writes":[[`, `"writes":[{"path":"/x"},[`, 1)), &objects))
	require.Error(t, schema.Validate(objects), "the schema must not admit object writes")
}

func bodyDigest(b []byte) string { return skeletonOf(&V02Predicate{}, b).Meta.Trace.SHA256 }

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return b
}
