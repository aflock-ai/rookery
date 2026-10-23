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

package nodeapprove

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// pendingFile holds the one open request. The device code in it is what
// polls, so it is owner-only like the node's own state.
const pendingFile = "approval.json"

// Pending is an open approval request: what setup polls with and what it
// shows the approver. verification_uri_complete is never kept or shown,
// because a link that carries the code is an approval anyone can forward (§6).
type Pending struct {
	DeviceCode      string    `json:"device_code"`
	UserCode        string    `json:"user_code"`
	VerificationURI string    `json:"verification_uri"`
	ExpiresAt       time.Time `json:"expires_at"`
	EKSPKISHA256    string    `json:"ek_spki_sha256"`
	Interval        int       `json:"interval,omitempty"`
	// Platform and TenantID are what the request was opened against. A
	// run against another platform or tenant never resumes it.
	Platform string `json:"platform"`
	TenantID string `json:"tenant_id"`
}

// loadPending reads dir/approval.json: (nil, nil) when there is none or it is
// unreadable as a request, which only costs a new code; an error when the
// directory or file is a symlink or reachable by group or other.
func loadPending(dir string) (*Pending, error) {
	if err := private(dir); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	p := filepath.Join(dir, pendingFile)
	fi, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s (mode %v) must be a regular file private to its owner (0600)", p, fi.Mode())
	}
	b, err := os.ReadFile(p) // #nosec G304 -- setup's own state dir, mode checked above
	if err != nil {
		return nil, err
	}
	return decodePending(b), nil
}

// decodePending is the request b holds, or nil when b is not a whole one.
func decodePending(b []byte) *Pending {
	var pd Pending
	if json.Unmarshal(b, &pd) != nil || pd.DeviceCode == "" || pd.UserCode == "" || pd.EKSPKISHA256 == "" ||
		pd.Platform == "" || pd.TenantID == "" {
		return nil
	}
	return &pd
}

func private(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() || fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s (mode %v) must be a directory private to its owner (0700)", dir, fi.Mode())
	}
	return nil
}

// savePending writes the whole request or nothing: a 0600 temp file renamed
// over the old one, so an interrupt leaves either no request or a usable one.
func savePending(dir string, p *Pending) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := private(dir); err != nil {
		return err
	}
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".approval-*.json")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, err = tmp.Write(b)
	if err = errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, pendingFile))
}

func clearPending(dir string) error {
	if err := os.Remove(filepath.Join(dir, pendingFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
