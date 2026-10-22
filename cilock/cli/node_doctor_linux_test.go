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

//go:build linux

// jade:ring local

package cli

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/catalog"
	"github.com/aflock-ai/rookery/cilock/internal/nodeinstall"
	"github.com/stretchr/testify/require"
)

// Two messages sent operators to `cilock node doctor` before it existed
// (nodeinstall/doctor.go, nodestatus/fact.go). It exists behind the gate.
func TestNodeDoctorExistsBehindTheGate(t *testing.T) {
	for _, gate := range []string{"", "1"} {
		t.Setenv("CILOCK_EXPERIMENTAL_NODE", gate)
		c, _, err := New().Find([]string{"node", "doctor"})
		require.Equal(t, gate == "1", err == nil && c.Name() == "doctor", "gate %q", gate)
	}
}

// A failed check fails the run; a warn or a skip does not. --json is one
// array of every check.
func TestWriteDoctorExitsNonZeroOnlyOnAFailedCheck(t *testing.T) {
	ok := []nodeinstall.Check{{Name: "systemd", Status: "pass"}, {Name: "tpm", Status: "warn", Detail: "no /dev/tpmrm0"},
		{Name: "transient-unit-refused", Status: "skip"}}
	var out bytes.Buffer
	require.NoError(t, writeDoctor(&out, ok, false))
	require.Contains(t, out.String(), "no /dev/tpmrm0")

	failing := []nodeinstall.Check{ok[0], ok[1], ok[2], {Name: "polkit-rule", Status: "fail", Detail: "differs"}}
	out.Reset()
	require.ErrorIs(t, writeDoctor(&out, failing, true), errDoctorFailed)
	var got []nodeinstall.Check
	require.NoError(t, json.Unmarshal(out.Bytes(), &got))
	require.Equal(t, failing, got)
}

// Every `cilock node …` and `cilock agent …` command a refusal remedy tells a
// person to run exists. The node-signer-identity remedy named a principal in
// `cilock node status`, which has no principal fact; this keeps a node
// remedy from pointing at something that is not there.
func TestCatalogNodeRemediesNameCommandsThatExist(t *testing.T) {
	t.Setenv("CILOCK_EXPERIMENTAL_NODE", "1")
	cmdRe := regexp.MustCompile(`cilock ((?:node|agent) [a-z][a-z-]*)`)
	seen := 0
	for _, e := range catalog.All() {
		for _, m := range cmdRe.FindAllStringSubmatch(e.Remedy, -1) {
			seen++
			words := strings.Fields(m[1])
			c, rest, err := New().Find(words)
			require.NoError(t, err, "%s: %q", e.Code, m[0])
			require.Empty(t, rest, "%s: %q is not a command", e.Code, m[0])
			require.Equal(t, words[1], c.Name(), "%s: %q", e.Code, m[0])
		}
	}
	require.Positive(t, seen, "no node or agent command found in any remedy; the regexp is stale")
	for _, e := range catalog.All() {
		if e.Code == "node-signer-identity" {
			require.NotContains(t, e.Remedy, "node status names the principal")
			require.Contains(t, e.Remedy, "cilock agent status")
		}
	}
}
