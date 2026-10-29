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

// Package dagger records what a `dagger check` run executed, read from
// Dagger's own OpenTelemetry trace rather than from its text report.
//
// Input source. Dagger 1.0 prints a human report (`--progress report`) and
// exports an OTLP trace to $OTEL_EXPORTER_OTLP_ENDPOINT. The report is a
// display format with no schema; the trace carries each check's name, its
// pass/fail attribute, the cache outcome of every container exec beneath it,
// the sha256 content digest of every host directory it read, and the per-test
// spans Dagger's Go runner emits. So the attestor reads the trace.
//
// Mechanism. The attestor runs in the prematerial stage, before the wrapped
// command: it opens an OTLP/HTTP receiver on 127.0.0.1 (a random port) and
// points the OTEL_EXPORTER_OTLP_* variables of the cilock process, which the
// wrapped command inherits, at it. In Finalize, after the command has exited,
// it stops the receiver, restores the variables and builds the record. The
// receiver makes no outbound connection and keeps the trace in memory only;
// nothing in the trace leaves the machine through this attestor.
//
// Error contract. The attestor observes and records; it does not gate. A
// failed check, a failing test, a run with zero checks or no trace at all are
// results, recorded in the predicate for a policy to judge. Attest returns an
// error only when the receiver cannot be started, which means nothing could
// be observed.
package dagger

import (
	"crypto"
	_ "embed"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/detection"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/invopop/jsonschema"
)

//go:embed detector.yaml
var detectorYAML []byte

const (
	Name    = "dagger"
	Type    = "https://aflock.ai/attestations/dagger/v0.1"
	RunType = attestation.PreMaterialRunType
)

var (
	_ attestation.Attestor  = &Attestor{}
	_ attestation.Subjecter = &Attestor{}
	_ attestation.Finalizer = &Attestor{}
)

func init() {
	attestation.RegisterAttestation(Name, Type, RunType, func() attestation.Attestor {
		return New()
	})
	detection.Register(Name, detectorYAML)
}

// Receiver describes what the loopback OTLP receiver took in.
type Receiver struct {
	// Requests is the number of trace exports decoded.
	Requests int `json:"requests"`
	// Spans is the number of spans decoded, a span exported twice counted twice.
	Spans int `json:"spans"`
	// Truncated is true when the run exported more than the attestor keeps
	// (1,048,576 spans or 256 MiB of span data); the record then covers only
	// the spans kept.
	Truncated bool `json:"truncated"`
	// Rejected lists exports the receiver refused, with the reason (at most 16).
	Rejected []string `json:"rejected,omitempty"`
}

// Attestor is the dagger/v0.1 predicate.
type Attestor struct {
	// DaggerVersion is the Dagger CLI release that exported the trace
	// (resource attribute dagger.io/client.version); comma-joined if the
	// wrapped command ran more than one.
	DaggerVersion string `json:"daggerVersion,omitempty"`
	// TraceReceived is true when at least one trace export decoded.
	TraceReceived bool `json:"traceReceived"`
	// DoNotTrack records whether DO_NOT_TRACK was set (non-empty, not 0 or
	// false) in the environment the wrapped command inherited.
	DoNotTrack  bool         `json:"doNotTrack"`
	Invocations []Invocation `json:"invocations"`
	Checks      []Check      `json:"checks"`
	Summary     Summary      `json:"summary"`
	Receiver    Receiver     `json:"receiver"`

	mu   sync.Mutex
	recv *receiver
	env  []savedEnv
}

func New() *Attestor {
	return &Attestor{Invocations: []Invocation{}, Checks: []Check{}}
}

func (a *Attestor) Name() string                 { return Name }
func (a *Attestor) Type() string                 { return Type }
func (a *Attestor) RunType() attestation.RunType { return RunType }

func (a *Attestor) Schema() *jsonschema.Schema {
	return jsonschema.Reflect(&a)
}

type savedEnv struct {
	key, value string
	set        bool
}

// otelEnv is what the wrapped command's OTLP exporter is pointed at. The
// signal-specific variables are set too: an exporter prefers them over the
// generic one, so a user's own OTEL_EXPORTER_OTLP_TRACES_ENDPOINT would
// otherwise send the trace past the receiver.
func otelEnv(endpoint string) [][2]string {
	return [][2]string{
		{"OTEL_EXPORTER_OTLP_ENDPOINT", endpoint},
		{"OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf"},
		{"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", endpoint + "/v1/traces"},
		{"OTEL_EXPORTER_OTLP_TRACES_PROTOCOL", "http/protobuf"},
	}
}

func doNotTrack() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("DO_NOT_TRACK")))
	return v != "" && v != "0" && v != "false"
}

// Attest starts the receiver and points the wrapped command's exporter at it.
func (a *Attestor) Attest(_ *attestation.AttestationContext) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.recv != nil {
		return nil
	}
	r, err := startReceiver()
	if err != nil {
		return fmt.Errorf("dagger: cannot open a loopback OTLP receiver, so the trace cannot be observed: %w", err)
	}
	a.recv = r
	a.DoNotTrack = doNotTrack()
	for _, kv := range otelEnv(r.endpoint) {
		prev, set := os.LookupEnv(kv[0])
		if set && prev != kv[1] {
			// The name only: an endpoint can carry credentials.
			log.Warnf("(attestation/dagger) %s is replaced by the attestor's loopback receiver for this run", kv[0])
		}
		a.env = append(a.env, savedEnv{key: kv[0], value: prev, set: set})
		if err := os.Setenv(kv[0], kv[1]); err != nil {
			a.restoreEnvLocked()
			r.stop()
			a.recv = nil
			return fmt.Errorf("dagger: cannot set %s: %w", kv[0], err)
		}
	}
	return nil
}

func (a *Attestor) restoreEnvLocked() {
	for i := len(a.env) - 1; i >= 0; i-- {
		e := a.env[i]
		if e.set {
			_ = os.Setenv(e.key, e.value)
		} else {
			_ = os.Unsetenv(e.key)
		}
	}
	a.env = nil
}

// Finalize runs after the wrapped command exited: it stops the receiver,
// restores the environment and records what the trace showed.
func (a *Attestor) Finalize(_ *attestation.AttestationContext) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	r := a.recv
	if r == nil {
		return nil
	}
	a.recv = nil
	r.stop()
	a.restoreEnvLocked()
	a.record(r)
	return nil
}

func (a *Attestor) record(r *receiver) {
	rec := buildRecord(r.set)
	a.DaggerVersion = rec.daggerVersion
	a.Invocations = rec.invocations
	if a.Invocations == nil {
		a.Invocations = []Invocation{}
	}
	a.Checks = rec.checks
	if a.Checks == nil {
		a.Checks = []Check{}
	}
	a.Summary = rec.summary
	r.mu.Lock()
	a.Receiver = Receiver{Requests: r.requests, Rejected: r.rejected}
	r.mu.Unlock()
	r.set.mu.Lock()
	a.Receiver.Spans = r.set.received
	a.Receiver.Truncated = r.set.truncated
	r.set.mu.Unlock()
	a.TraceReceived = a.Receiver.Requests > 0
}

// subjectPrefix names a check's input content key. The key is a lookup
// subject: it finds earlier evidence for the same content and vouches for
// nothing (attestation.lookupOnlySubjects).
const subjectPrefix = "dagger:input:"

// Subjects names each check's input content, so evidence for a check can be
// found by what it read: a rebased commit whose check reads the same content
// has the same InputKey. A check that ran more than once on different inputs
// gets one subject per input, keyed by the input too, so no input is dropped.
func (a *Attestor) Subjects() map[string]cryptoutil.DigestSet {
	keys := map[string]map[string]bool{}
	for _, c := range a.Checks {
		if link, key, ok := c.inputSubject(); ok {
			if keys[link] == nil {
				keys[link] = map[string]bool{}
			}
			keys[link][key] = true
		}
	}
	subjects := map[string]cryptoutil.DigestSet{}
	for link, set := range keys {
		for key := range set {
			name := subjectPrefix + link
			if len(set) > 1 {
				name = withInputKey(name, key)
			}
			subjects[name] = cryptoutil.DigestSet{{Hash: crypto.SHA256}: key}
		}
	}
	return subjects
}

// withInputKey qualifies a subject name with the input key it names. The
// link part is escaped (escapeLink), so a name with "@" is always this form
// and two different (link, key) pairs never share a name.
func withInputKey(name, key string) string { return name + "@sha256:" + key }

// escapeLink percent-encodes "%" and "@" in a check link, so no link can
// spell the "@sha256:" suffix withInputKey appends.
func escapeLink(link string) string {
	return strings.ReplaceAll(strings.ReplaceAll(link, "%", "%25"), "@", "%40")
}

// inputSubject returns the check's link and its input key as bare hex.
func (c Check) inputSubject() (string, string, bool) {
	key := strings.TrimPrefix(c.InputKey, "sha256:")
	if _, err := hex.DecodeString(key); err != nil || len(key) != 64 {
		return "", "", false
	}
	return escapeLink(c.Name), key, true
}
