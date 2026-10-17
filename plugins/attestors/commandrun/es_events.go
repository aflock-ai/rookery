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

package commandrun

import (
	"bytes"
	"encoding/json"
	"errors"
)

// The macOS Endpoint Security event stream as `eslogger --format json`
// serialises it: one es_message_t per JSON object. Only the fields this
// backend reads are declared; everything else (the exec event's env in
// particular, which carries every secret the build has) is dropped by the
// decoder and never kept.
//
// This file is platform-neutral so the parser and the state machine built on
// it (es_tree.go) are unit-tested on every OS from recorded-shape fixtures;
// only the live session (a later change) talks to the real eslogger.
//
// Field names follow Apple's es_message_t / es_process_t / es_file_t
// structure names, which is what eslogger's JSON uses. Any name the bench
// Mac's eslogger spells differently shows up as an empty field here, and the
// tests in es_tree_test.go are the place to correct it against a real
// capture.

// esToken is an audit token's process identity: pid plus pidversion. The
// kernel assigns a fresh pidversion to every process creation AND to every
// exec, so two incarnations of a pid are never the same token, and a
// process's token before an exec differs from its token after. A pid alone
// is a name that wraps; this does not.
type esToken struct {
	PID     int
	Version uint32
}

// valid reports whether the token names a process at all. An absent or
// zeroed audit_token decodes to pid 0, and keying a process under it would
// file every such process under one name.
func (t esToken) valid() bool { return t.PID > 0 }

type esAuditToken struct {
	PID        int    `json:"pid"`
	PIDVersion uint32 `json:"pidversion"`
}

func (a esAuditToken) token() esToken { return esToken{PID: a.PID, Version: a.PIDVersion} }

// esFile is es_file_t: the path the kernel resolved, and whether it cut it.
type esFile struct {
	Path          string `json:"path"`
	PathTruncated bool   `json:"path_truncated"`
}

// esProcess is es_process_t.
type esProcess struct {
	AuditToken       esAuditToken `json:"audit_token"`
	ParentAuditToken esAuditToken `json:"parent_audit_token"`
	PPID             int          `json:"ppid"`
	Executable       esFile       `json:"executable"`
	CDHash           string       `json:"cdhash"`
	SigningID        string       `json:"signing_id"`
	TeamID           string       `json:"team_id"`
	IsPlatformBinary bool         `json:"is_platform_binary"`
	StartTime        string       `json:"start_time"`
}

type esExecEvent struct {
	Target esProcess `json:"target"`
	Args   []string  `json:"args"`
}

type esForkEvent struct {
	Child esProcess `json:"child"`
}

type esExitEvent struct {
	Stat int `json:"stat"`
}

type esCloseEvent struct {
	Modified bool `json:"modified"`
	// WasMappedWritable is set when the file was mapped writable while the
	// descriptor was open (eslogger 11+): stores through such a mapping
	// change the file without a write(2) and may leave Modified false, so
	// the state machine treats it as a write too.
	WasMappedWritable bool   `json:"was_mapped_writable"`
	Target            esFile `json:"target"`
}

// esEventBody is the `event` object: exactly one key, named after the event.
// The name is what routes the event; the numeric event_type is recorded but
// not relied on, so a renumbering in a new OS cannot misroute silently.
type esEventBody struct {
	Exec  *esExecEvent  `json:"exec"`
	Fork  *esForkEvent  `json:"fork"`
	Exit  *esExitEvent  `json:"exit"`
	Close *esCloseEvent `json:"close"`
}

// esMessage is es_message_t.
type esMessage struct {
	Version      int         `json:"version"`
	SeqNum       *uint64     `json:"seq_num"`
	GlobalSeqNum *uint64     `json:"global_seq_num"`
	Time         string      `json:"time"`
	EventType    int         `json:"event_type"`
	Process      esProcess   `json:"process"`
	Event        esEventBody `json:"event"`
}

// kind names the event, or "" for one this backend did not subscribe to.
func (m *esMessage) kind() string {
	e := &m.Event
	switch {
	case e.Exec != nil:
		return "exec"
	case e.Fork != nil:
		return "fork"
	case e.Exit != nil:
		return "exit"
	case e.Close != nil:
		return "close"
	}
	return ""
}

var errESNotAnObject = errors.New("not a JSON object")

// decodeESMessage decodes one eslogger record. A line that is not an object
// is not an event (eslogger writes its diagnostics to stderr, but a stdout
// banner must not be read as a dropped event either way).
func decodeESMessage(b []byte) (*esMessage, error) {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || b[0] != '{' {
		return nil, errESNotAnObject
	}
	var m esMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// esSeqTracker turns the kernel's per-client sequence numbers into a drop
// count. ES stamps every message with global_seq_num (consecutive across all
// events for this client) and seq_num (consecutive per event type); a hole
// in either is the kernel saying it dropped messages. The global number is
// the authority when present, with the per-type numbers as the fallback for
// an older message version that lacks it.
//
// Both counters start at 0 for a fresh client, so the first message seen is
// measured against that baseline, not taken as the start of the sequence: a
// stream whose first global_seq_num is 4 lost the four before it. Without
// the baseline the only drops counted would be those after the first
// delivery, and a client that was starved from its first event would report
// none.
type esSeqTracker struct {
	nextGlobal uint64
	nextType   map[int]uint64
	tracked    bool
	dropped    uint64
	gaps       uint64
}

func newESSeqTracker() *esSeqTracker { return &esSeqTracker{nextType: make(map[int]uint64)} }

// observe records the message's numbers and returns how many events the
// kernel dropped immediately before it (0 when none). A number below the one
// expected (a repeat, or a counter that restarted) drops nothing and resets
// the expectation to the message, so a restarted stream is not read as a
// huge gap.
func (t *esSeqTracker) observe(m *esMessage) uint64 {
	switch {
	case m.GlobalSeqNum != nil:
		t.tracked = true
		cur := *m.GlobalSeqNum
		var missing uint64
		if cur > t.nextGlobal {
			missing = cur - t.nextGlobal
		}
		t.nextGlobal = cur + 1
		return t.count(missing)
	case m.SeqNum != nil:
		t.tracked = true
		cur := *m.SeqNum
		var missing uint64
		if want := t.nextType[m.EventType]; cur > want {
			missing = cur - want
		}
		t.nextType[m.EventType] = cur + 1
		return t.count(missing)
	}
	return 0
}

func (t *esSeqTracker) count(missing uint64) uint64 {
	if missing > 0 {
		t.dropped += missing
		t.gaps++
	}
	return missing
}
