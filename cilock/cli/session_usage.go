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
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/aflock-ai/rookery/attestation/log"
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
//
// The count is kept between checkpoints (usageState, beside the session's
// record), so a checkpoint reads only the records added since the last one
// counted: a session of n actions reads its log once, not n times. The kept
// count is a base only for the same session and epoch, and only while the
// epoch's leaves still hash to the head it was counted at and its sum (an
// HMAC under the session's salt over the whole entry) still holds; otherwise
// it is dropped and the log counted from its start. The sum catches an entry
// edited or copied from another session, not a writer who holds the salt: it
// is local state, worth what the transcript beside it is worth, and the
// numbers are the harness's either way. A checkpoint at the kept head
// rewrites nothing.

// usageRecords reads the records the usage is counted over; tests replace it.
// It is not readRecords, whose calls the segment tests count.
var usageRecords = agentevent.ReadRecordsAt

// usageHarness is usagecount's harness for a checkpoint's adapter.
var usageHarness = map[string]string{
	agentevent.AdapterClaudeCode: usagecount.HarnessClaudeCode,
	agentevent.AdapterCodex:      usagecount.HarnessCodex,
}

// usageState is a session's running count at one head of one epoch; Offset
// is the transcript bytes Head covers, newlines included, and Sum is
// usageSum over the rest.
type usageState struct {
	Session string          `json:"session"`
	Epoch   int             `json:"epoch"`
	Head    agentevent.Head `json:"head"`
	Offset  int64           `json:"offset"`
	Counter json.RawMessage `json:"counter"`
	Sum     string          `json:"sum"`
}

// usageSumDomain separates the kept count's sum from any other use of the salt.
const usageSumDomain = "cilock agent-session-usage kept count v1\n"

// usageSum is the hex HMAC-SHA256, keyed by the session's salt, of k's JSON
// with Sum empty: it binds the session, epoch, head, offset and every total
// the counter holds.
func usageSum(salt []byte, k usageState) (string, error) {
	k.Sum = ""
	b, err := json.Marshal(k)
	if err != nil {
		return "", err
	}
	m := hmac.New(sha256.New, salt)
	m.Write([]byte(usageSumDomain))
	m.Write(b)
	return hex.EncodeToString(m.Sum(nil)), nil
}

// writeUsage writes the kept count; tests count its calls.
var writeUsage = writeWhole

// usageStatePath is where harness's session keeps its running count.
func usageStatePath(st agentevent.Store, harness string) string {
	return filepath.Join(st.Dir, harness+".usage")
}

// sessionUsage is the usage record beside cp, counted from the records
// synced's head covers, which are checked against its leaves: the kept count
// plus the records since its head, or every record when no kept count is a
// base for this head. One leaf is one transcript line
// (agentevent/transcript.go), and the counter reads at most one response or
// one unreadable record from a line, so the record's responses + unreadable
// <= treeHead.size holds for an honest count.
func sessionUsage(st agentevent.Store, h string, s agentevent.Session, synced agentevent.Synced, cp *agentsession.Attestor) (*agentsessionusage.Attestor, error) {
	harness, ok := usageHarness[cp.Capture.Adapter]
	if !ok {
		return nil, fmt.Errorf("adapter %q has no usage counter", cp.Capture.Adapter)
	}
	if agentevent.Head(cp.TreeHead) != synced.State.Head || cp.Epoch != synced.State.Epoch {
		return nil, fmt.Errorf("the checkpoint's head is not the head this sync read")
	}
	salt, err := hex.DecodeString(s.Salt)
	if err != nil {
		return nil, err
	}
	path := usageStatePath(st, h)
	size := synced.State.Head.Size
	c, from, offset, kept := keptUsage(path, harness, s.ID, salt, synced)
	if size > from {
		lines, end, err := usageRecords(synced.State.Transcript, salt, synced.Leaves, from, size, offset)
		if err != nil && from > 0 {
			// The kept count's records are not where it said: count from the start.
			c, kept = usagecount.NewCounter(harness), false
			lines, end, err = usageRecords(synced.State.Transcript, salt, synced.Leaves, 0, size, 0)
		}
		if err != nil {
			return nil, err
		}
		c.Add(lines)
		offset = end
	}
	u := c.Usage()
	rec, err := agentsessionusage.NewUsage(agentsessionusage.Attestor{Rollup: agentsessionusage.Rollup{
		Session:    cp.Session.ID,
		Epoch:      cp.Epoch,
		TreeHead:   agentsessionusage.Head{Size: cp.TreeHead.Size, Root: cp.TreeHead.Root},
		Source:     u.Source,
		Usage:      u.ByModel,
		Responses:  u.Responses,
		Unreadable: u.Unreadable,
	}})
	if err != nil {
		return nil, err
	}
	if !kept || from != size {
		keepUsage(path, salt, usageState{Session: s.ID, Epoch: synced.State.Epoch, Head: synced.State.Head, Offset: offset}, c)
	}
	return rec, nil
}

// keptUsage is the kept count, the records it covers and the bytes they span,
// when it is a base for synced (kept true): its sum holds, the same session
// and epoch, a head that is a prefix of the epoch's leaves, and a counter
// that read exactly that head's records. Anything else (none kept,
// unreadable, a sum that does not hold, another epoch, a head the leaves no
// longer extend) is a new counter from the start.
func keptUsage(path, harness, session string, salt []byte, synced agentevent.Synced) (*usagecount.Counter, uint64, int64, bool) {
	fresh := func() (*usagecount.Counter, uint64, int64, bool) { return usagecount.NewCounter(harness), 0, 0, false }
	b, err := os.ReadFile(path) // #nosec G304 -- <store dir>/<validated UUID>.usage
	if err != nil {
		return fresh()
	}
	var k usageState
	if json.Unmarshal(b, &k) != nil {
		return fresh()
	}
	if sum, err := usageSum(salt, k); err != nil || !hmac.Equal([]byte(sum), []byte(k.Sum)) {
		return fresh()
	}
	if k.Session != session || k.Epoch != synced.State.Epoch || k.Offset < 0 ||
		k.Head.Size > uint64(len(synced.Leaves)) || agentevent.HeadOf(synced.Leaves[:k.Head.Size]) != k.Head {
		return fresh()
	}
	c, err := usagecount.Resume(harness, k.Counter)
	if err != nil || c.Lines() != k.Head.Size {
		return fresh()
	}
	return c, k.Head.Size, k.Offset, true
}

// keepUsage replaces the kept count with c at k's head, summed under salt,
// whole or not at all. A count that cannot be kept is recounted at the next
// checkpoint.
func keepUsage(path string, salt []byte, k usageState, c *usagecount.Counter) {
	var err error
	if k.Counter, err = json.Marshal(c); err == nil {
		if k.Sum, err = usageSum(salt, k); err == nil {
			err = writeUsage(path, k)
		}
	}
	if err != nil {
		log.Warnf("agent-session-usage: keeping the session's count: %v; the next checkpoint counts the log from its start", err)
	}
}

// writeWhole replaces path with v's JSON through a rename.
func writeWhole(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".usage-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
