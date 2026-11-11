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
	"runtime"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/stretchr/testify/require"
)

// Linux backends always observe inputs. The macOS backend answers for the
// session before the run and for what the run declared afterwards.
func TestTraceObservesInputsByPlatform(t *testing.T) {
	rc := New(WithTracing(true))
	var cov attestation.TraceInputCoverage = rc
	require.True(t, cov.TraceObservesInputs(), "before the run every traced backend expects to observe inputs")
	if runtime.GOOS != "darwin" {
		return
	}
	rc.darwinTraceDiag = &DarwinTraceDiagnostics{FileReadsObserved: true}
	require.True(t, cov.TraceObservesInputs())
	rc.darwinTraceDiag = &DarwinTraceDiagnostics{FileReadsObserved: true, FileReadRateExceeded: 3}
	require.True(t, cov.TraceObservesInputs(), "a rate-ceiling crossing is a declared risk, not measured loss")
	for _, d := range []*DarwinTraceDiagnostics{
		{FileReadsObserved: false},
		{FileReadsObserved: true, FileReadHeartbeatsLost: 1},
		// A monitor that did not measure the whole run is the file-reads-lost
		// gap too: zero lost heartbeats from it is not evidence.
		{FileReadsObserved: true, FileReadHeartbeatMonitor: "the heartbeat probe exited before the stop"},
	} {
		rc.darwinTraceDiag = d
		require.False(t, cov.TraceObservesInputs(), "%+v must not stand as complete inputs", *d)
	}
}

// Read events with a stable digest become inputs labelled collector-open; a
// lossy run contributes none.
func TestDarwinReadEventsBecomeLabelledInputs(t *testing.T) {
	rc := New(WithTracing(true))
	ds, err := cryptoutil.NewDigestSet(map[string]string{"sha256": strings.Repeat("a", 64)})
	require.NoError(t, err)
	rc.Processes = []ProcessInfo{{SyscallEvents: []SyscallEvent{
		{Syscall: syscallFileReadData, Path: "/deps/.m2/x.jar", FileAtCollectorOpen: &FileSnapshot{Status: "digest-at-collector-open", Digest: ds}},
		{Syscall: syscallFileReadData, Path: "/deps/gone", FileAtCollectorOpen: &FileSnapshot{Status: "missing-at-capture"}},
	}}}
	rc.darwinTraceDiag = &DarwinTraceDiagnostics{FileReadsObserved: true}
	in := rc.TraceInputs()
	require.Contains(t, in, "/deps/.m2/x.jar")
	require.Equal(t, collectorOpenSource, in["/deps/.m2/x.jar"].Source)
	require.NotContains(t, in, "/deps/gone", "a read with no digest commits to no content")

	rc.darwinTraceDiag.FileReadHeartbeatsLost = 2
	require.Empty(t, rc.TraceInputs(), "a run that declared read loss contributes no read inputs")
}
