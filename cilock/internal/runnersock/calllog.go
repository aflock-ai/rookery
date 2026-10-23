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

package runnersock

import (
	"encoding/json"
	"io"
	"os"
	"sync"
	"time"

	ne "github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

// CallLog is the end-to-end harnesses' view of the socket (design note D10):
// one JSON line per admitted request, in the GitLab fork's mock log format
// (PROTOCOL-cilock.md, "Mock daemon log"). Only the experimental
// runner-serve entry opens one. The job token is deleted from the request
// before it is encoded, never redacted in place, so not even its length is
// written.
type CallLog struct {
	mu  sync.Mutex
	w   io.Writer
	now func() time.Time
}

// OpenCallLog creates path 0600 and refuses one that already exists.
func OpenCallLog(path string) (*CallLog, io.Closer, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- operator-named, created exclusively
	if err != nil {
		return nil, nil, err
	}
	return &CallLog{w: f, now: time.Now}, f, nil
}

type callLine struct {
	Time     string          `json:"time"`
	Type     string          `json:"type"`
	Stage    string          `json:"stage"`
	Request  json.RawMessage `json:"request"`
	Response any             `json:"response"`
	Peer     map[string]int  `json:"peer"`
	FDs      []string        `json:"fd_sha256,omitempty"`
}

func (l *CallLog) record(pid int, line []byte, ans any, fds []string) {
	// Only a request that parses is written, and nothing is taken from one
	// that does not, its type and stage included: a refused line can carry
	// anything anywhere, the job token included (Codex on #15216).
	req := map[string]json.RawMessage{}
	var head struct {
		Type  string `json:"type"`
		Stage string `json:"stage"`
	}
	if _, err := ne.ParseRunnerRequest(line); err == nil && json.Unmarshal(line, &req) == nil && json.Unmarshal(line, &head) == nil {
		delete(req, "job_token")
	} else {
		req, head.Type, head.Stage = map[string]json.RawMessage{}, "", ""
	}
	reqJSON, err := json.Marshal(req)
	if err != nil {
		return
	}
	b, err := json.Marshal(callLine{Time: l.now().UTC().Format(time.RFC3339Nano), Type: head.Type, Stage: head.Stage,
		Request: reqJSON, Response: ans, Peer: map[string]int{"pid": pid}, FDs: fds})
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = l.w.Write(append(b, '\n'))
}
