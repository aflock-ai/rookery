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

package nodectl

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReadTakesExactlyOneLinePerMessage(t *testing.T) {
	r := NewReader(strings.NewReader(`{"type":"spec","launch_id":"a","argv":["/bin/true"]}` + "\n" + `{"type":"go"}` + "\n"))
	var s Spec
	require.NoError(t, Read(r, &s))
	require.Equal(t, []string{"/bin/true"}, s.Argv)
	var v Verdict
	require.NoError(t, Read(r, &v), "the second message is still in the same reader")
	require.NoError(t, v.Validate())

	for name, bad := range map[string]string{
		"no newline":    `{"type":"go"}`,
		"unknown field": `{"type":"go","uid":0}` + "\n",
		"two values":    `{"type":"go"}{"type":"go"}` + "\n",
		"stray brace":   `{"type":"go"}}` + "\n",
		"stray bracket": `{"type":"go"}]` + "\n",
		"trailing word": `{"type":"go"} x` + "\n",
		"oversize":      `{"type":"refuse","code":"` + strings.Repeat("a", maxMessageBytes) + `"}` + "\n",
	} {
		require.Error(t, Read(NewReader(strings.NewReader(bad)), &v), name)
	}
}

func TestHelloAndVerdictValidation(t *testing.T) {
	d := strings.Repeat("a", 64)
	good := Hello{Type: TypeHello, AgentExeSHA256: d, CilockExeSHA256: d, EnvNamesSHA256: d}
	require.NoError(t, good.Validate())
	for name, mutate := range map[string]func(*Hello){
		"type":      func(h *Hello) { h.Type = TypeGo },
		"short":     func(h *Hello) { h.AgentExeSHA256 = d[:63] },
		"uppercase": func(h *Hello) { h.CilockExeSHA256 = strings.ToUpper(d) },
		"no env":    func(h *Hello) { h.EnvNamesSHA256 = "" },
		"cdhash":    func(h *Hello) { h.AgentCDHash = d[:39] },
		"cdhash up": func(h *Hello) { h.AgentCDHash = strings.ToUpper(d[:40]) },
		"cdhash 64": func(h *Hello) { h.AgentCDHash = d },
	} {
		h := good
		mutate(&h)
		require.Error(t, h.Validate(), name)
	}
	for _, v := range []Verdict{{Type: TypeGo, Code: "x"}, {Type: TypeRefuse}, {Type: "maybe"}} {
		require.Error(t, v.Validate(), v)
	}
	require.NoError(t, Verdict{Type: TypeRefuse, Code: "readback"}.Validate())
	// A Mac shim names the agent's cdhash; a Linux shim names none.
	mac := good
	mac.AgentCDHash = d[:40]
	require.NoError(t, mac.Validate())
}

// A retired G1 shim's hello names the key it wrote into the box. The node
// refuses it at Read, before any field is trusted, rather than ignore the key.
func TestReadRefusesAHelloCarryingASessionKey(t *testing.T) {
	d := strings.Repeat("a", 64)
	old := `{"type":"hello","agent_exe_sha256":"` + d + `","cilock_exe_sha256":"` + d + `","env_names_sha256":"` + d +
		`","session_pub_der_b64":"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE"}` + "\n"
	var h Hello
	require.ErrorContains(t, Read(NewReader(strings.NewReader(old)), &h), "session_pub_der_b64")
	cur := `{"type":"hello","agent_exe_sha256":"` + d + `","cilock_exe_sha256":"` + d + `","env_names_sha256":"` + d + `"}` + "\n"
	require.NoError(t, Read(NewReader(strings.NewReader(cur)), &h))
	require.NoError(t, h.Validate())
}
