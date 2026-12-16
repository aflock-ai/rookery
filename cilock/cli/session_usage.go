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
	"encoding/hex"
	"fmt"

	"github.com/aflock-ai/rookery/cilock/agentevent"
	agentsession "github.com/aflock-ai/rookery/plugins/attestors/agent-session"
	agentsessionusage "github.com/aflock-ai/rookery/plugins/attestors/agent-session-usage"
	"github.com/aflock-ai/rookery/plugins/attestors/agent-session-usage/usagecount"
)

// The checkpoint's token usage rides beside it
// (docs/design/planned/pushgate-compute/tokens-signed.md, decisions 2 and 9):
// the cumulative usage of the records [0, treeHead.size) of the checkpoint's
// epoch, bound to the checkpoint's session, epoch and head. This slice signs
// the root session only, so the record lists no children and does not claim
// the list complete.

// usageRecords reads the records the usage is counted over; tests replace it.
// It is not readRecords, whose calls the segment tests count.
var usageRecords = agentevent.ReadRecords

// usageHarness is usagecount's harness for a checkpoint's adapter.
var usageHarness = map[string]string{
	agentevent.AdapterClaudeCode: usagecount.HarnessClaudeCode,
	agentevent.AdapterCodex:      usagecount.HarnessCodex,
}

// sessionUsage is the usage record beside cp, read from the records synced's
// head covers, which are checked against its leaves. One leaf is one
// transcript line (agentevent/transcript.go), and Count reads at most one
// response or one unreadable record from a line, so the record's
// responses + unreadable <= treeHead.size holds for an honest count.
func sessionUsage(s agentevent.Session, synced agentevent.Synced, cp *agentsession.Attestor) (*agentsessionusage.Attestor, error) {
	harness, ok := usageHarness[cp.Capture.Adapter]
	if !ok {
		return nil, fmt.Errorf("adapter %q has no usage counter", cp.Capture.Adapter)
	}
	if agentevent.Head(cp.TreeHead) != synced.State.Head || cp.Epoch != synced.State.Epoch {
		return nil, fmt.Errorf("the checkpoint's head is not the head this sync read")
	}
	var lines [][]byte
	if size := synced.State.Head.Size; size > 0 {
		salt, err := hex.DecodeString(s.Salt)
		if err != nil {
			return nil, err
		}
		if lines, err = usageRecords(synced.State.Transcript, salt, synced.Leaves, 0, size); err != nil {
			return nil, err
		}
	}
	u := usagecount.Count(harness, lines)
	return agentsessionusage.NewUsage(agentsessionusage.Attestor{Rollup: agentsessionusage.Rollup{
		Session:    cp.Session.ID,
		Epoch:      cp.Epoch,
		TreeHead:   agentsessionusage.Head{Size: cp.TreeHead.Size, Root: cp.TreeHead.Root},
		Source:     u.Source,
		Usage:      u.ByModel,
		Responses:  u.Responses,
		Unreadable: u.Unreadable,
	}})
}
