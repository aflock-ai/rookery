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

package sessionupload

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// MaxObjectBytes is the largest segment object the platform takes
// (judge-api/pkg/agentsessions MaxSegmentBytes).
const MaxObjectBytes = 8 << 20

// Request is one segment upload, PUT
// /api/agent-sessions/{session}/epochs/{epoch}/segments/{from}-{to} (13.3),
// all of it but the bearer, so an upload a written checkpoint names can be
// sent again byte for byte.
type Request struct {
	// Platform is where the request goes; a request owed to one platform is
	// never sent to another.
	Platform   string   `json:"platform"`
	Session    string   `json:"session"`
	Epoch      int      `json:"epoch"`
	From       uint64   `json:"from"`
	To         uint64   `json:"to"`
	TreeRoot   string   `json:"treeRoot"`
	Frontier   []string `json:"frontier"`
	Repository string   `json:"repository"`
	Node       string   `json:"node"`
	StartedAt  string   `json:"startedAt"`
	Nonce      string   `json:"nonce"`
	SHA256     string   `json:"sha256"`
	Object     []byte   `json:"object"`
	// CaptureRevision is the tenant's capture revision the session first
	// read (X-Capture-Revision); the platform refuses another with 403.
	CaptureRevision *int64 `json:"captureRevision,omitempty"`
	// EndOffset is the transcript bytes records [0, To) take, newlines
	// included; it is never sent.
	EndOffset int64 `json:"endOffset,omitempty"`
}

// Result is what became of an upload.
type Result int

const (
	// Stored: 201, or 200 for the same bytes already stored.
	Stored Result = iota
	// CaptureOff: 403, capture is off for the repository (or the platform
	// does not take this agent as the session's owner). Nothing was stored.
	CaptureOff
	// Refused: 409 (other bytes for the range), 422 (the segment does not
	// verify) or another 4xx. Sending it again cannot change the answer.
	Refused
	// Unavailable: 404 or 405, the platform has no upload door.
	Unavailable
	// Retry: no answer, 401 (the bearer expired), 408, 429 or 5xx; the
	// segment may or may not be stored, and the same bytes go again.
	Retry
)

func (r Result) String() string {
	return [...]string{"stored", "capture off", "refused", "no upload door", "no answer"}[r]
}

// Put sends r to the platform at base as the agent holding bearer.
func Put(ctx context.Context, c *http.Client, base, bearer string, r *Request) (Result, error) {
	if r.CaptureRevision == nil {
		// No consent revision, no transcript bytes on the wire.
		return Refused, errors.New("the segment carries no capture revision; not sent")
	}
	u := fmt.Sprintf("%s/api/agent-sessions/%s/epochs/%d/segments/%d-%d",
		strings.TrimSuffix(base, "/"), url.PathEscape(r.Session), r.Epoch, r.From, r.To)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(r.Object))
	if err != nil {
		return Retry, err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Content-Type", "application/zstd")
	req.Header.Set("X-Segment-Sha256", r.SHA256)
	req.Header.Set("X-Tree-Size", strconv.FormatUint(r.To, 10))
	req.Header.Set("X-Tree-Root", r.TreeRoot)
	if len(r.Frontier) > 0 {
		req.Header.Set("X-Tree-Frontier", strings.Join(r.Frontier, ","))
	}
	req.Header.Set("X-Repository", r.Repository)
	req.Header.Set("X-Session-Node", r.Node)
	req.Header.Set("X-Session-Started-At", r.StartedAt)
	req.Header.Set("X-Session-Nonce", r.Nonce)
	req.Header.Set("X-Capture-Revision", strconv.FormatInt(*r.CaptureRevision, 10))
	resp, err := c.Do(req)
	if err != nil {
		return Retry, err
	}
	defer resp.Body.Close() //nolint:errcheck // best-effort cleanup
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	res := classify(resp.StatusCode)
	if res == Stored {
		return Stored, nil
	}
	return res, fmt.Errorf("the platform answered %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
}

func classify(status int) Result {
	switch {
	case status == http.StatusCreated, status == http.StatusOK:
		return Stored
	case status == http.StatusForbidden:
		return CaptureOff
	case status == http.StatusNotFound, status == http.StatusMethodNotAllowed:
		return Unavailable
	case status == http.StatusUnauthorized, status == http.StatusRequestTimeout, status == http.StatusTooManyRequests, status >= 500:
		return Retry
	case status >= 400:
		return Refused
	}
	return Retry
}

// State is what the client keeps of one session's uploads: in Epoch, records
// [0, Uploaded) are acknowledged; Platform is where the session's segments
// go, kept across epochs; Withheld stops the session's uploads (the platform
// changed, a segment was not acknowledged, capture was off or changed, or a
// backlog is over the size cap), since the platform serves only a chain from
// record 0.
type State struct {
	Epoch    int    `json:"epoch"`
	Uploaded uint64 `json:"uploaded"`
	// UploadedOffset is the transcript bytes the acknowledged records take.
	UploadedOffset int64  `json:"uploadedOffset,omitempty"`
	Platform       string `json:"platform,omitempty"`
	Withheld       bool   `json:"withheld,omitempty"`
	// CaptureRevision is the tenant's capture revision read when the session
	// started, its consent baseline; any other later withholds the session.
	CaptureRevision *int64 `json:"captureRevision,omitempty"`
	// Owed is a segment sent with no answer, kept byte for byte (its key is
	// its session, epoch, from, to and sha256) and sent again before anything
	// new; OwedAttempts counts its sends, OwedWait the actions to skip first.
	Owed         *Request `json:"owed,omitempty"`
	OwedAttempts int      `json:"owedAttempts,omitempty"`
	OwedWait     int      `json:"owedWait,omitempty"`
	// Staged is the segment a checkpoint names, written here before the
	// checkpoint names it and until the action records its collection's
	// outcome: written, it becomes Owed; not written, it is dropped.
	Staged *Request `json:"staged,omitempty"`
}

// LoadState reads the state at path; a missing file is the zero state.
func LoadState(path string) (State, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- <store dir>/<validated UUID>.upload
	if errors.Is(err, os.ErrNotExist) {
		return State{}, nil
	} else if err != nil {
		return State{}, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return State{}, fmt.Errorf("upload state %s: %w", path, err)
	}
	return s, nil
}

// SaveState replaces the state at path, whole or not at all.
func SaveState(path string, s State) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".upload-*")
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
