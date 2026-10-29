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

package dagger

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMain doubles as a fake `dagger` binary. When cilock's command-run execs
// this test binary with DAGATT_FAKE_DAGGER=<fixture dir>, it sends the
// fixture's recorded trace exports to the endpoint in its environment, the way
// the Dagger CLI does, and exits with the recorded exit code.
func TestMain(m *testing.M) {
	if dir := os.Getenv("DAGATT_FAKE_DAGGER"); dir != "" {
		os.Exit(fakeDagger(dir))
	}
	os.Exit(m.Run())
}

func fakeDagger(dir string) int {
	endpoint := os.Getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
	if endpoint == "" {
		fmt.Fprintln(os.Stderr, "fake dagger: no OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
		return 97
	}
	raw, err := os.ReadFile(filepath.Join(dir, "traces.otlp.gz")) //nolint:gosec // test fixture
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 98
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return 98
	}
	raw, _ = io.ReadAll(zr)
	for len(raw) > 4 {
		n := binary.BigEndian.Uint32(raw)
		resp, err := http.Post(endpoint, "application/x-protobuf", bytes.NewReader(raw[4:4+n])) //nolint:gosec,noctx // loopback test endpoint
		if err != nil || resp.StatusCode != http.StatusOK {
			fmt.Fprintln(os.Stderr, "fake dagger: export failed", err)
			return 99
		}
		_ = resp.Body.Close()
		raw = raw[4+n:]
	}
	code, _ := os.ReadFile(filepath.Join(dir, "exit")) //nolint:gosec // test fixture
	rc, _ := strconv.Atoi(strings.TrimSpace(string(code)))
	return rc
}

// runUnderCilock runs the attestor beside a command-run that execs the fake
// dagger for scenario, the way `cilock run -a dagger -- dagger check` does.
func runUnderCilock(t *testing.T, scenario string) (*Attestor, attestation.CompletedAttestor) {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("testdata", scenario))
	require.NoError(t, err)
	t.Setenv("DAGATT_FAKE_DAGGER", dir)
	self, err := os.Executable()
	require.NoError(t, err)
	a := New()
	cr := commandrun.New(commandrun.WithCommand([]string{self, "check", "--progress", "report"}), commandrun.WithSilent(true))
	ctx, err := attestation.NewContext("dagger-check", []attestation.Attestor{a, cr}, attestation.WithWorkingDir(t.TempDir()))
	require.NoError(t, err)
	require.NoError(t, ctx.RunAttestors())
	var mine attestation.CompletedAttestor
	for _, c := range ctx.CompletedAttestors() {
		if c.Attestor.Name() == Name {
			mine = c
		}
	}
	return a, mine
}

func TestAttestorRecordsTheWrappedCommandsTrace(t *testing.T) {
	a, done := runUnderCilock(t, "cold")
	require.NoError(t, done.Error)

	assert.True(t, a.TraceReceived)
	assert.Equal(t, "v1.0.0-beta.19", a.DaggerVersion)
	assert.Equal(t, 7, a.Summary.TestsPassed)
	assert.Equal(t, len(fixtureBodies(t, "cold")), a.Receiver.Requests)
	assert.Empty(t, a.Receiver.Rejected)
	assert.False(t, a.Receiver.Truncated)

	// The predicate round-trips through JSON with the documented field names.
	b, err := json.Marshal(a)
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(b, &m))
	for _, k := range []string{"daggerVersion", "traceReceived", "doNotTrack", "invocations", "checks", "summary", "receiver"} {
		assert.Contains(t, m, k)
	}
}

// The error contract (see secretscan/error_contract_test.go): an attestor
// observes and records; it does not gate. A failing test and a run with zero
// checks are results. They stay in the payload and Attest/Finalize report no
// error, so the evidence reaches the signed collection for a policy to refuse.
func TestFailingRunIsARecordedResultNotAnAttestorError(t *testing.T) {
	for _, scenario := range []string{"fail", "zero", "testsoff"} {
		t.Run(scenario, func(t *testing.T) {
			a, done := runUnderCilock(t, scenario)
			require.NoError(t, done.Error, "a result is never an attestor error")
			assert.True(t, a.TraceReceived)
		})
	}
	a, _ := runUnderCilock(t, "fail")
	assert.Equal(t, 2, a.Summary.TestsFailed)
	assert.Equal(t, 1, a.Summary.ChecksFailed)
}

func TestNoTraceIsRecordedAsNoTrace(t *testing.T) {
	a := New()
	cr := commandrun.New(commandrun.WithCommand([]string{"sh", "-c", "exit 0"}), commandrun.WithSilent(true))
	ctx, err := attestation.NewContext("x", []attestation.Attestor{a, cr}, attestation.WithWorkingDir(t.TempDir()))
	require.NoError(t, err)
	require.NoError(t, ctx.RunAttestors())
	for _, c := range ctx.CompletedAttestors() {
		require.NoError(t, c.Error, c.Attestor.Name())
	}
	assert.False(t, a.TraceReceived)
	assert.Empty(t, a.Checks)
	assert.NotNil(t, a.Checks, "checks serializes as [], not null, so a policy can count it")
	assert.Equal(t, Summary{}, a.Summary)
}

func TestReceiverStartFailureIsAnObservationFailure(t *testing.T) {
	orig := listenLoopback
	listenLoopback = func() (net.Listener, error) { return nil, errors.New("no sockets") }
	t.Cleanup(func() { listenLoopback = orig })

	err := New().Attest(&attestation.AttestationContext{})
	require.Error(t, err)
	assert.False(t, attestation.IsSoftError(err))
	assert.Contains(t, err.Error(), "cannot be observed")
}

func TestEnvironmentIsPointedAtLoopbackAndRestored(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "https://collector.example:4318")
	require.NoError(t, os.Unsetenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"))
	t.Setenv("DO_NOT_TRACK", "1")

	a := New()
	require.NoError(t, a.Attest(&attestation.AttestationContext{}))
	ep := os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT")
	assert.Regexp(t, `^http://127\.0\.0\.1:\d+$`, ep, "the receiver binds the loopback interface only")
	assert.Equal(t, ep+"/v1/traces", os.Getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"))
	assert.Equal(t, "http/protobuf", os.Getenv("OTEL_EXPORTER_OTLP_PROTOCOL"))
	assert.True(t, a.DoNotTrack)

	require.NoError(t, a.Finalize(&attestation.AttestationContext{}))
	assert.Equal(t, "https://collector.example:4318", os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"))
	_, set := os.LookupEnv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
	assert.False(t, set, "a variable the attestor added is removed again")

	// The listener is closed.
	resp, err := http.Post(ep+"/v1/traces", "application/x-protobuf", strings.NewReader("")) //nolint:noctx // test
	if err == nil {
		_ = resp.Body.Close()
	}
	assert.Error(t, err)
}

func TestDoNotTrackValues(t *testing.T) {
	for v, want := range map[string]bool{"": false, "0": false, "false": false, "1": true, "true": true} {
		t.Setenv("DO_NOT_TRACK", v)
		assert.Equal(t, want, doNotTrack(), "DO_NOT_TRACK=%q", v)
	}
}

func TestReceiverRejectsWhatItCannotRead(t *testing.T) {
	r, err := startReceiver()
	require.NoError(t, err)
	defer r.stop()
	post := func(path, ct, enc string, body []byte) int {
		req, err := http.NewRequest(http.MethodPost, r.endpoint+path, bytes.NewReader(body)) //nolint:noctx // test
		require.NoError(t, err)
		req.Header.Set("Content-Type", ct)
		if enc != "" {
			req.Header.Set("Content-Encoding", enc)
		}
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	assert.Equal(t, http.StatusUnsupportedMediaType, post("/v1/traces", "application/json", "", []byte("{}")))
	assert.Equal(t, http.StatusBadRequest, post("/v1/traces", "application/x-protobuf", "", []byte{0xff, 0xff}))
	assert.Equal(t, http.StatusOK, post("/v1/logs", "application/x-protobuf", "", []byte("anything")))
	assert.Equal(t, http.StatusOK, post("/v1/metrics", "application/x-protobuf", "", []byte("anything")))
	assert.Equal(t, http.StatusNotFound, post("/elsewhere", "application/x-protobuf", "", nil))

	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(fixtureBodies(t, "zero")[0])
	require.NoError(t, zw.Close())
	assert.Equal(t, http.StatusOK, post("/v1/traces", "application/x-protobuf", "gzip", gz.Bytes()))

	r.mu.Lock()
	defer r.mu.Unlock()
	assert.Equal(t, 1, r.requests, "only the decoded trace export counts")
	assert.Len(t, r.rejected, 2)
}

func TestSubjectsAreTheChecksInputKeys(t *testing.T) {
	cold, _ := runUnderCilock(t, "cold")
	warm, _ := runUnderCilock(t, "warm")

	key := "dagger:input:" + findCheck(record{checks: cold.Checks}, goTestCheck).Name
	require.Contains(t, cold.Subjects(), key)
	assert.Equal(t, cold.Subjects()[key], warm.Subjects()[key], "a cache hit on the same content names the same subject")
	assert.Len(t, cold.Subjects(), 2)
	assert.Empty(t, New().Subjects())
}

func TestSchemaReflects(t *testing.T) {
	s := New().Schema()
	require.NotNil(t, s)
	b, err := json.Marshal(s)
	require.NoError(t, err)
	assert.Contains(t, string(b), "inputKey")
}
