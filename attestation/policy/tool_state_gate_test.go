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

package policy

import (
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
)

// pinnedGoToolStateRego admits a command-run's files dimension when its only
// gap is opens-unhashed and every one of those opens is a Go telemetry
// counter (summary.toolStateOpens) that a program whose digest the policy
// pins kept by mapping it shared and writable. cilock itself exempts none of
// them (plugins/attestors/commandrun/tool_state.go): a program the build
// ships at a toolchain path looks the same to the tracer, so only the pin
// tells the real toolchain apart. The policy author lists the sha256 of each
// Go toolchain program that keeps counters (go, compile, asm, link, ...).
// docs/design/trace-coverage.md ("Tool state") carries the same module.
const pinnedGoToolStateRego = `package commandrun.files_pinned_go

pinned_go := {PINS}

_s := input.summary

_s := input.attestation.summary

_files := object.get(object.get(object.get(_s, "coverage", {}), "dimensions", {}), "files", {})

files_complete {
	object.get(_files, "complete", false) == true
}

files_complete {
	gaps := {g | g := object.get(_files, "gaps", [])[_]}
	gaps == {"opens-unhashed"}
	admitted := sum([e.count |
		e := object.get(_s, "toolStateOpens", [])[_]
		e.kind == "go-telemetry"
		e.mappedSharedWritable == true
		e.everyOpenWritable == true
		pinned_go[object.get(object.get(e, "openerDigest", {}), "sha256", "")]
	])
	admitted == object.get(object.get(_s, "diagnostics", {}), "unhashedOpensTotal", -1)
}

deny[msg] {
	not files_complete
	msg := "files incomplete: a files gap other than Go telemetry counters kept by a pinned Go toolchain"
}
`

const (
	goPinned   = "1111111111111111111111111111111111111111111111111111111111111111"
	goUnpinned = "2222222222222222222222222222222222222222222222222222222222222222"
)

func toolStateBody(gaps, entries string, total int) string {
	return `{"_meta":{"version":"v0.2"},"summary":{"coverage":{"dimensions":{"files":{"complete":` +
		map[bool]string{true: "true", false: "false"}[gaps == ""] + `,"gaps":[` + gaps + `]}}},` +
		`"diagnostics":{"unhashedOpensTotal":` + strconv.Itoa(total) + `},"toolStateOpens":[` + entries + `]}}`
}

// counter is one tool-state entry; mapped and everyOpen set its two flags
// independently, so a case can hold one true and the other false.
func counter(opener, sha string, count int, mapped, everyOpen bool) string {
	return `{"kind":"go-telemetry","path":"/root/.config/go/telemetry/local/compile@x.count","dev":2049,"ino":7,` +
		`"mappedSharedWritable":` + map[bool]string{true: "true", false: "false"}[mapped] +
		`,"everyOpenWritable":` + map[bool]string{true: "true", false: "false"}[everyOpen] +
		`,"opener":"` + opener + `","openerDigest":{"sha256":"` + sha + `"},"count":` + strconv.Itoa(count) + `}`
}

func TestPinnedGoToolState_PinnedDigestAdmitsTheCounters(t *testing.T) {
	body := toolStateBody(`"opens-unhashed"`,
		counter("/usr/local/go/pkg/tool/linux_amd64/compile", goPinned, 1100, true, true)+","+
			counter("/usr/local/go/bin/go", goPinned, 40, true, true), 1140)
	if err := evalToolStateGate(t, body, goPinned); err != nil {
		t.Fatalf("counters kept by the pinned toolchain must be admitted: %v", err)
	}
	// The cross-step input shape reads the same.
	att := attestation.NewRawAttestation(commandRunV02, []byte(body))
	if err := EvaluateRegoPolicy(att, toolStatePolicy(goPinned), map[string]interface{}{"build": map[string]interface{}{}}); err != nil {
		t.Fatalf("cross-step shape: %v", err)
	}
}

// A program at the toolchain's path that is not the pinned toolchain keeps
// the gap: the path is what a build can fake, the digest is not.
func TestPinnedGoToolState_UnpinnedBinGoStaysAGap(t *testing.T) {
	body := toolStateBody(`"opens-unhashed"`, counter("/work/bin/go", goUnpinned, 1, true, true), 1)
	assertToolStateDenied(t, body, goPinned)
}

func TestPinnedGoToolState_EverythingElseStaysAGap(t *testing.T) {
	for name, body := range map[string]string{
		// One unhashed open is not a named counter.
		"an open beyond the counters": toolStateBody(`"opens-unhashed"`, counter("/usr/local/go/bin/go", goPinned, 3, true, true), 4),
		// One counter is kept by an unpinned program.
		"one opener unpinned": toolStateBody(`"opens-unhashed"`,
			counter("/usr/local/go/bin/go", goPinned, 3, true, true)+","+counter("/work/bin/go", goUnpinned, 1, true, true), 4),
		// No mapping evidence, or a read-only open among the process's opens.
		"not mapped": toolStateBody(`"opens-unhashed"`, counter("/usr/local/go/bin/go", goPinned, 1, false, false), 1),
		// Mapped, but one of the process's opens was read-only.
		"mapped, not every open writable": toolStateBody(`"opens-unhashed"`, counter("/usr/local/go/bin/go", goPinned, 1, true, false), 1),
		// Another files gap besides the counters.
		"another gap": toolStateBody(`"opens-unhashed","execs-undigested"`, counter("/usr/local/go/bin/go", goPinned, 1, true, true), 1),
		// Nothing named.
		"no entries": toolStateBody(`"opens-unhashed"`, "", 5),
	} {
		t.Run(name, func(t *testing.T) { assertToolStateDenied(t, body, goPinned) })
	}
	// No pin at all admits nothing.
	assertToolStateDenied(t, toolStateBody(`"opens-unhashed"`, counter("/usr/local/go/bin/go", goPinned, 1, true, true), 1), "")
}

func TestPinnedGoToolState_CompleteFilesPass(t *testing.T) {
	if err := evalToolStateGate(t, toolStateBody("", "", 0), goPinned); err != nil {
		t.Fatalf("complete files must pass: %v", err)
	}
}

const commandRunV02 = "https://aflock.ai/attestations/command-run/v0.2"

func toolStatePolicy(pins ...string) []RegoPolicy {
	set := "set()"
	if len(pins) > 0 && pins[0] != "" {
		set = `{"` + strings.Join(pins, `", "`) + `"}`
	}
	return []RegoPolicy{{Name: "commandrun-files-pinned-go.rego", Module: []byte(strings.Replace(pinnedGoToolStateRego, "{PINS}", set, 1))}}
}

func evalToolStateGate(t *testing.T, body string, pins ...string) error {
	t.Helper()
	return EvaluateRegoPolicy(attestation.NewRawAttestation(commandRunV02, []byte(body)), toolStatePolicy(pins...))
}

func assertToolStateDenied(t *testing.T, body string, pins ...string) {
	t.Helper()
	err := evalToolStateGate(t, body, pins...)
	var denied ErrPolicyDenied
	if !errors.As(err, &denied) {
		t.Fatalf("want the policy's deny, got %v", err)
	}
}
