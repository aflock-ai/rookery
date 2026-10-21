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

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
)

// `cilock daemon status` answered by cilockd itself must not probe the
// listener: the probe dials 127.0.0.1:7717 as the daemon's own uid, which the
// daemon closes at accept, so the tool reported not-listening while it was the
// thing answering (cilock-d-ux.md F15). Under the daemon the verified caller is
// on the context, and the answer is "listening" without a dial. Nothing listens
// on the port in this test, so a dial would fail it.
func TestDaemonStatusUnderTheDaemonDoesNotProbeItself(t *testing.T) {
	for _, asJSON := range []bool{false, true} {
		cmd := daemonStatusCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		args := []string{}
		if asJSON {
			args = append(args, "--json")
		}
		cmd.SetArgs(args)
		cmd.SetContext(mcptools.WithCaller(context.Background(), conformanceCaller))
		if err := cmd.Execute(); err != nil {
			t.Fatalf("json=%v: daemon status under the daemon: %v (%s)", asJSON, err, out.String())
		}
		if asJSON {
			var rep struct {
				OK     bool          `json:"ok"`
				Checks []DoctorCheck `json:"checks"`
			}
			if err := json.Unmarshal(out.Bytes(), &rep); err != nil || !rep.OK || len(rep.Checks) != 1 || rep.Checks[0].Status != doctorPass {
				t.Fatalf("json report: %s (%v)", out.String(), err)
			}
			continue
		}
		if !strings.Contains(out.String(), "listening") || strings.Contains(out.String(), "not-listening") {
			t.Fatalf("text report: %q", out.String())
		}
	}
}
