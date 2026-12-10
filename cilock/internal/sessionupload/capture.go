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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// CaptureTTL is how long a capture answer is used before it is read again
// (agent-sessions.md 4: cached for at most five minutes).
const CaptureTTL = 5 * time.Minute

// Capture is the tenant's capture setting as the platform answered it.
// Revision bumps on every change of the setting; nil when the answer carried
// none (a platform from before revisions), which allows no upload.
type Capture struct {
	On       bool   `json:"on"`
	Revision *int64 `json:"revision,omitempty"`
}

// GetCapture reads GET /api/agent-sessions/capture as the agent holding
// bearer; repo, when not "", is sent as ?repository= for display. Any answer
// but a 200 whose capture is "on" or "off" is an error, never a setting; a
// revision, when present, is a non-negative integer.
func GetCapture(ctx context.Context, c *http.Client, base, bearer, repo string) (Capture, error) {
	u := strings.TrimSuffix(base, "/") + "/api/agent-sessions/capture"
	if repo != "" {
		u += "?repository=" + url.QueryEscape(repo)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return Capture{}, err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return Capture{}, err
	}
	defer resp.Body.Close() //nolint:errcheck // best-effort cleanup
	if resp.StatusCode != http.StatusOK {
		return Capture{}, fmt.Errorf("the capture setting: the platform answered %d", resp.StatusCode)
	}
	var got struct {
		Capture  string `json:"capture"`
		Revision *int64 `json:"revision"`
	}
	// The whole body is the answer: at most 4 KiB, one JSON object, nothing
	// after it.
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err != nil {
		return Capture{}, fmt.Errorf("the capture setting: %w", err)
	}
	if len(body) > 4096 {
		return Capture{}, errors.New("the capture setting is longer than 4 KiB")
	}
	if err := json.Unmarshal(body, &got); err != nil {
		return Capture{}, fmt.Errorf("the capture setting: %w", err)
	}
	if got.Revision != nil && *got.Revision < 0 {
		return Capture{}, fmt.Errorf("the capture revision %d is negative", *got.Revision)
	}
	switch got.Capture {
	case "on":
		return Capture{On: true, Revision: got.Revision}, nil
	case "off":
		return Capture{Revision: got.Revision}, nil
	}
	return Capture{}, fmt.Errorf("the capture setting %q is neither on nor off", got.Capture)
}

// CaptureCache keeps capture answers in one file, per platform and
// repository, for CaptureTTL.
type CaptureCache struct {
	Path string
	Now  func() time.Time
}

type cachedCapture struct {
	Capture
	At time.Time `json:"at"`
}

func (c CaptureCache) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c CaptureCache) read() map[string]cachedCapture {
	m := map[string]cachedCapture{}
	b, err := os.ReadFile(c.Path) // #nosec G304 -- <store dir>/capture.json
	if err == nil && json.Unmarshal(b, &m) != nil {
		m = map[string]cachedCapture{} // an unreadable cache is an empty one
	}
	return m
}

// Lookup is the answer for key read within CaptureTTL, if there is one. An
// answer stamped in the future is not used.
func (c CaptureCache) Lookup(key string) (Capture, bool) {
	e, found := c.read()[key]
	age := c.now().Sub(e.At)
	if !found || age < 0 || age >= CaptureTTL {
		return Capture{}, false
	}
	return e.Capture, true
}

// Remember records the answer for key, whole or not at all, and drops answers
// past CaptureTTL.
func (c CaptureCache) Remember(key string, got Capture) error {
	now := c.now()
	m := c.read()
	m[key] = cachedCapture{Capture: got, At: now.UTC()}
	for k, e := range m {
		if now.Sub(e.At) >= CaptureTTL {
			delete(m, k)
		}
	}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(c.Path), ".capture-*")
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
	return os.Rename(f.Name(), c.Path)
}
