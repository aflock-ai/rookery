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

package agentsessionusage

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/testkit"
	"github.com/aflock-ai/rookery/plugins/attestors/agent-session-usage/usagecount"
)

// replayEnv holds the recorded predicate the catalog fixture replays. Only
// this test binary reads it: the hook below is the replay, and no other
// binary has one.
const replayEnv = "AGENT_SESSION_USAGE_TESTKIT_REPLAY"

func init() {
	replay = func() (*Attestor, error) {
		raw := os.Getenv(replayEnv)
		if raw == "" {
			return nil, ErrNotFilled
		}
		var rec Attestor
		dec := json.NewDecoder(strings.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&rec); err != nil {
			return nil, fmt.Errorf("the replayed agent-session-usage record: %w", err)
		}
		return NewUsage(rec)
	}
}

func TestFixtures(t *testing.T) {
	fxs, err := testkit.LoadFixtures("testdata/fixtures")
	if err != nil {
		t.Fatalf("load fixtures: %v", err)
	}
	if len(fxs) == 0 {
		t.Fatal("no fixtures found under testdata/fixtures")
	}
	for _, fx := range fxs {
		t.Run(fx.Name, func(t *testing.T) {
			res := testkit.RunAttestorWithFixture(t, fx)
			res.AssertContract(t, fx)
		})
	}
}

// TestAReplayedRecordIsHeldToEveryCheck: the replay fills the attestor only
// through NewUsage, so a forged record is refused like a filled one, and a
// record with an unknown field is refused outright.
func TestAReplayedRecordIsHeldToEveryCheck(t *testing.T) {
	honest, _ := json.Marshal(valid())
	t.Setenv(replayEnv, string(honest))
	a := New()
	if err := a.Attest(nil); err != nil || !a.filled {
		t.Fatalf("an honest replay: %v", err)
	}
	forged := valid()
	forged.Usage = map[string]usagecount.Tokens{"m": {Input: -1}}
	bad, _ := json.Marshal(forged)
	t.Setenv(replayEnv, string(bad))
	if err := New().Attest(nil); err == nil {
		t.Error("a replayed record with a negative count was accepted")
	}
	t.Setenv(replayEnv, `{"text":"x"}`)
	if err := New().Attest(nil); err == nil {
		t.Error("a replayed record with an unknown field was accepted")
	}
	t.Setenv(replayEnv, "")
	if err := New().Attest(nil); !errors.Is(err, ErrNotFilled) {
		t.Errorf("no replay recorded: %v", err)
	}
}
