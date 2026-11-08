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

// Package changeapproval is a person's approval of one exact change: one
// repository, base and head commit, the digest of the changed paths a gate
// observed, and the policy release the approval is for. The predicate is
// facts only; a verifier decides whether the signer is a person and not the
// change's author. Design: docs/design/planned/policy-drafting.md section 6
// (judge).
package changeapproval

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
)

// Type is the predicate type.
const Type = "https://testifysec.com/attestations/change-approval/v0.1"

// DecisionApprove is the only decision v0.1 records. A person who does not
// approve signs nothing; there is no signed "reject" a gate could misread.
const DecisionApprove = "approve"

// MaxWatchpoints bounds the touched-watchpoint list one approval names.
const MaxWatchpoints = 500

// Watchpoint is one touched sensitive watchpoint the approver was shown.
type Watchpoint struct {
	ID       string `json:"id"`
	Path     string `json:"path"`
	Category string `json:"category"`
}

// Predicate is what a person signs.
type Predicate struct {
	// Repository is the connection id, github.com/<owner>/<repo>.
	Repository string `json:"repository"`
	// BaseCommit and HeadCommit are full lowercase hex commit ids (40 or 64).
	BaseCommit string `json:"base_commit"`
	HeadCommit string `json:"head_commit"`
	// ChangesDigest is the lowercase hex SHA-256 of the observed changes the
	// gate computed for base..head (pushgate observed-changes/v1).
	ChangesDigest string `json:"changes_digest"`
	// ReleaseDigest is the lowercase hex SHA-256 of the policy release the
	// approval is for. An approval for one release says nothing to another.
	ReleaseDigest string       `json:"release_digest"`
	Watchpoints   []Watchpoint `json:"watchpoints"`
	Decision      string       `json:"decision"`
	// SignerEmail must equal the signing certificate's email; a verifier
	// checks that, and this field is never trusted on its own.
	SignerEmail string    `json:"signer_email"`
	ApprovedAt  time.Time `json:"approved_at"`
}

var (
	repositoryPattern = regexp.MustCompile(`^github\.com/[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9._-]{1,100}$`)
	commitPattern     = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
	sha256Pattern     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	categoryPattern   = regexp.MustCompile(`^[a-z][a-z_]{0,40}$`)
)

// Validate checks every field. It reports the first problem it finds.
func (p Predicate) Validate() error {
	if err := p.validateChange(); err != nil {
		return err
	}
	if err := p.validateApproval(); err != nil {
		return err
	}
	return validateWatchpoints(p.Watchpoints)
}

func (p Predicate) validateChange() error {
	switch {
	case !repositoryPattern.MatchString(p.Repository) || strings.Contains(p.Repository, "/../") || strings.HasSuffix(p.Repository, "/.") || strings.HasSuffix(p.Repository, "/.."):
		return fmt.Errorf("repository %q is not github.com/<owner>/<repo>", p.Repository)
	case !commitPattern.MatchString(p.BaseCommit):
		return fmt.Errorf("base commit %q is not a full lowercase commit id", p.BaseCommit)
	case !commitPattern.MatchString(p.HeadCommit):
		return fmt.Errorf("head commit %q is not a full lowercase commit id", p.HeadCommit)
	case p.BaseCommit == p.HeadCommit:
		return fmt.Errorf("base and head are the same commit; there is no change to approve")
	case !sha256Pattern.MatchString(p.ChangesDigest):
		return fmt.Errorf("changes digest %q is not lowercase hex sha256", p.ChangesDigest)
	case !sha256Pattern.MatchString(p.ReleaseDigest):
		return fmt.Errorf("release digest %q is not lowercase hex sha256", p.ReleaseDigest)
	}
	return nil
}

func (p Predicate) validateApproval() error {
	switch {
	case p.Decision != DecisionApprove:
		return fmt.Errorf("decision %q: v0.1 records only %q", p.Decision, DecisionApprove)
	case !validEmail(p.SignerEmail):
		return fmt.Errorf("signer email %q is not an address", p.SignerEmail)
	case p.ApprovedAt.IsZero():
		return fmt.Errorf("approval time is missing")
	}
	return nil
}

func validateWatchpoints(ws []Watchpoint) error {
	if len(ws) > MaxWatchpoints {
		return fmt.Errorf("%d watchpoints, more than %d", len(ws), MaxWatchpoints)
	}
	seen := map[string]bool{}
	for i, w := range ws {
		switch {
		case strings.TrimSpace(w.ID) == "" || len(w.ID) > 100:
			return fmt.Errorf("watchpoint %d has no id", i)
		case seen[w.ID]:
			return fmt.Errorf("watchpoint %s is listed twice", w.ID)
		case w.Path == "" || len(w.Path) > 4096 || strings.HasPrefix(w.Path, "/"):
			return fmt.Errorf("watchpoint %s path %q is not repo-relative", w.ID, w.Path)
		case !categoryPattern.MatchString(w.Category):
			return fmt.Errorf("watchpoint %s category %q is not a category name", w.ID, w.Category)
		}
		seen[w.ID] = true
	}
	return nil
}

func validEmail(s string) bool {
	at := strings.LastIndex(s, "@")
	return at > 0 && at < len(s)-1 && len(s) <= 320 && !strings.ContainsAny(s, " \t\r\n<>")
}

// LoadWatchpoints reads a JSON array of {id, path, category}. An empty path
// means no watchpoints were shown, which is valid only for a release whose
// gate found none.
func LoadWatchpoints(path string) ([]Watchpoint, error) {
	if path == "" {
		return []Watchpoint{}, nil
	}
	raw, err := os.ReadFile(path) //nolint:gosec // the operator names the file
	if err != nil {
		return nil, fmt.Errorf("read watchpoints: %w", err)
	}
	var ws []Watchpoint
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := decodeOne(dec, &ws); err != nil {
		return nil, fmt.Errorf("watchpoints %s: %w", path, err)
	}
	if ws == nil {
		ws = []Watchpoint{}
	}
	return ws, nil
}

// Parse decodes a predicate strictly and validates it.
func Parse(raw []byte) (Predicate, error) {
	var p Predicate
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := decodeOne(dec, &p); err != nil {
		return Predicate{}, fmt.Errorf("change-approval predicate: %w", err)
	}
	if err := p.Validate(); err != nil {
		return Predicate{}, fmt.Errorf("change-approval predicate: %w", err)
	}
	return p, nil
}

// decodeOne decodes exactly one JSON value: anything but whitespace after it
// is refused, so a second value can never hide behind a valid first one.
func decodeOne(dec *json.Decoder, v any) error {
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after the JSON value")
	}
	return nil
}
