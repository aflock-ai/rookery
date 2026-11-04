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

package fleetchange

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Rounds 1 to 4 on the attestor PR were one defect: two readers of the same
// bytes, encoding/json's struct decoder and a hand-written presence check,
// and each round a place where they disagreed. These tests hold the single
// decoder that replaced them to its contract, enumerating the value space a
// record can carry rather than the cases a producer writes.

// For a record the producer can write, the strict decoder and encoding/json
// build the same predicate, whitespace included: strictness refuses, it
// never reinterprets.
func TestDecodeAgreesWithUnmarshalOnValidRecords(t *testing.T) {
	local := final()
	local.Host = Host{Name: "laptop"}
	exits := final()
	exits.Steps[0].Exit = -1
	exits.Steps = append(exits.Steps, exits.Steps[0])
	exits.Steps[1].Exit = 255
	escapes := final()
	argv := []string{"sh", "-c", "echo \"héllo\" <&> \x00   \\ \t"}
	escapes.Plan[0].Argv, escapes.Plan[0].ArgvSHA256, escapes.Plan[0].ArgvBytes = argv, ArgvSHA256(argv), ArgvBytes(argv)
	escapes.Steps[0].ArgvSHA256 = escapes.Plan[0].ArgvSHA256
	escapes.Steps[0].Output.Text = "\x00\x01\x1f\"\\/<>& \U0001F600\n"
	escapes.Detail = json.RawMessage(`{"a":[null,true,false,1.5e3,-0,"x\u0000<"],"b":{"c":{}},"d":[]}`)
	escapes.DetailTruncated = true
	scalarDetail := final()
	scalarDetail.Detail = json.RawMessage(`1`)
	stringDetail := final()
	stringDetail.Detail = json.RawMessage(`"free: 1"`)
	capped := final()
	big := []string{"sh", "-c", strings.Repeat("echo hello; ", 4000)}
	capped.Plan[0].Argv, capped.Plan[0].ArgvTruncated = CapArgv(big)
	capped.Plan[0].ArgvSHA256, capped.Plan[0].ArgvBytes = ArgvSHA256(big), ArgvBytes(big)
	capped.Steps[0].ArgvSHA256 = capped.Plan[0].ArgvSHA256
	capped.Steps[0].Output.Text, capped.Steps[0].Output.Truncated = Excerpt(strings.Repeat("line\n", 10000))
	capped.Detail, capped.DetailTruncated = CapDetail(json.RawMessage(`"` + strings.Repeat("<", MaxDetailBytes) + `"`))
	for name, p := range map[string]Predicate{"start": start(), "final": final(), "local": local, "exits": exits,
		"escapes": escapes, "scalar detail": scalarDetail, "string detail": stringDetail, "capped": capped} {
		t.Run(name, func(t *testing.T) {
			compact, err := json.Marshal(p)
			require.NoError(t, err)
			var indented bytes.Buffer
			require.NoError(t, json.Indent(&indented, compact, "", "  "))
			for _, b := range [][]byte{compact, append(append([]byte("\n "), indented.Bytes()...), '\n')} {
				got, err := Decode(b)
				require.NoError(t, err)
				var want Predicate
				require.NoError(t, json.Unmarshal(b, &want))
				require.Equal(t, want, got)
			}
		})
	}
}

// Whatever the strict decoder accepts, encoding/json reads the same way;
// and no input makes it panic.
func FuzzDecodeAgreesWithUnmarshal(f *testing.F) {
	for _, p := range []Predicate{start(), final()} {
		b, err := json.Marshal(p)
		require.NoError(f, err)
		f.Add(b)
	}
	f.Add([]byte(`{"version":"0.1"`))
	f.Add([]byte(`{"version":"0.1","exit":-0}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		got, err := Decode(b)
		if err != nil {
			return
		}
		var want Predicate
		require.NoError(t, json.Unmarshal(b, &want), "the strict decoder accepted what encoding/json refuses")
		require.Equal(t, want, got)
	})
}
