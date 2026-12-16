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

// Package agentsessionusage records the model token usage of a coding-agent
// session beside its agent-session checkpoint
// (docs/design/planned/pushgate-compute/tokens-signed.md): the cumulative usage
// of the records [0, treeHead.size) of the checkpoint's epoch, bound to the
// same session, epoch and tree head as the agent-session record in the same
// collection, and the same for each descendant session cilock syncs at that
// checkpoint. The counts come from usagecount.Count, the counter the platform's
// reparse calls. It carries no transcript text.
//
// # What it is worth
//
// The numbers are the harness's, as the signer counted them, so the record is
// Declared like the checkpoint. Its key is in the "satisfies nothing" family
// (judge-api/pkg/pushpolicy agentObservationKeys and the edge twin): no
// assertion is answered from it and no verdict reads it.
//
// # What it deliberately does not do
//
// It implements attestation.Attestor and nothing else, and takes no options:
// cilock adds it, filled, next to the checkpoint, and refuses to sign a
// record that is malformed.
package agentsessionusage

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/detection"
	"github.com/aflock-ai/rookery/plugins/attestors/agent-session-usage/usagecount"
	"github.com/invopop/jsonschema"
)

const (
	Name    = "agent-session-usage"
	Type    = "https://aflock.ai/attestations/agent-session-usage/v0.1"
	RunType = attestation.PreMaterialRunType

	// MaxChildren bounds the descendants one record lists; past it cilock
	// lists none and signs childrenComplete false (decision 5).
	MaxChildren = 64
	// maxNumber keeps every number below 2^53, so JavaScript reads it exactly.
	maxNumber = 1<<53 - 1
)

//go:embed detector.yaml
var detectorYAML []byte

// Attestor only. The assertion below is load-bearing and pinned by a test.
var _ attestation.Attestor = (*Attestor)(nil)

// Sources is the closed set of usagecount's sources.
var Sources = []string{usagecount.UsageClaudeMessage, usagecount.UsageCodexResponse, usagecount.UsageCodexCumulative}

var (
	uuidRE  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	hex64RE = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// emptyRoot is the RFC 6962 root of the empty tree, SHA-256 of nothing.
	emptyRoot = func() string { h := sha256.Sum256(nil); return hex.EncodeToString(h[:]) }()
)

// Head is the RFC 6962 tree head of the session log the usage covers; it
// equals the agent-session checkpoint's treeHead.
type Head struct {
	Size uint64 `json:"size"`
	Root string `json:"root"`
}

// Rollup is one session's cumulative usage at one head. Usage nil means the
// records hold no usage (never zero); Source is set exactly when Usage is.
type Rollup struct {
	Session    string                       `json:"session"`
	Epoch      int                          `json:"epoch"`
	TreeHead   Head                         `json:"treeHead"`
	Source     string                       `json:"source,omitempty" jsonschema:"enum=claude-message,enum=codex-response,enum=codex-cumulative"`
	Usage      map[string]usagecount.Tokens `json:"usage,omitempty"`
	Responses  int                          `json:"responses"`
	Unreadable int                          `json:"unreadable"`
}

// Attestor's exported fields are the predicate: the root session's rollup,
// flat, then its descendants.
type Attestor struct {
	Rollup
	Children         []Rollup `json:"children"`
	ChildrenComplete bool     `json:"childrenComplete"`

	filled bool
}

// New is the registry's empty attestor; it refuses to attest, since only
// cilock fills one (NewUsage).
func New() *Attestor { return &Attestor{Children: []Rollup{}} }

// NewUsage returns a filled attestor, or why the record would be malformed.
// Children nil is recorded as [].
func NewUsage(a Attestor) (*Attestor, error) {
	if a.Children == nil {
		a.Children = []Rollup{}
	}
	if err := a.check(); err != nil {
		return nil, fmt.Errorf("agent-session-usage: %w", err)
	}
	a.filled = true
	return &a, nil
}

func (a *Attestor) Name() string                 { return Name }
func (a *Attestor) Type() string                 { return Type }
func (a *Attestor) RunType() attestation.RunType { return RunType }
func (a *Attestor) Schema() *jsonschema.Schema   { return jsonschema.Reflect(a) }

func init() {
	attestation.RegisterAttestation(Name, Type, RunType, func() attestation.Attestor { return New() })
	detection.Register(Name, detectorYAML)
}

// ErrNotFilled is returned by Attest for an attestor cilock did not fill.
var ErrNotFilled = errors.New("agent-session-usage takes no options: cilock adds it next to the agent-session checkpoint of an attested action")

// replay fills an unfilled attestor in this package's own test binary (the
// catalog fixture's hermetic replay, fixture_test.go). It is nil in every
// other binary, so a cilock never takes a record from anywhere but its count.
var replay func() (*Attestor, error)

// Attest records the usage cilock filled. It reads nothing from the machine.
func (a *Attestor) Attest(_ *attestation.AttestationContext) error {
	if a.filled {
		return a.check()
	}
	if replay == nil {
		return ErrNotFilled
	}
	cp, err := replay()
	if err != nil {
		return err
	}
	*a = *cp
	return nil
}

func (a *Attestor) check() error {
	if err := a.Rollup.check(); err != nil {
		return err
	}
	if len(a.Children) > MaxChildren {
		return fmt.Errorf("children lists %d sessions, more than %d", len(a.Children), MaxChildren)
	}
	if !a.ChildrenComplete && len(a.Children) != 0 {
		return errors.New("children are listed only when the list is complete")
	}
	seen := map[string]bool{a.Session: true}
	for i, c := range a.Children {
		if err := c.check(); err != nil {
			return fmt.Errorf("children[%d]: %w", i, err)
		}
		if seen[c.Session] {
			return fmt.Errorf("children[%d]: session %s is listed twice or is the root", i, c.Session)
		}
		seen[c.Session] = true
	}
	return nil
}

func (r Rollup) check() error {
	switch {
	case !uuidRE.MatchString(r.Session):
		return errors.New("session is not a lowercase UUID")
	case r.Epoch < 0 || int64(r.Epoch) > maxNumber:
		return errors.New("epoch is not a count")
	case r.TreeHead.Size > maxNumber:
		return errors.New("treeHead size is not below 2^53")
	case !hex64RE.MatchString(r.TreeHead.Root):
		return errors.New("treeHead root is not 64 lowercase hex")
	case r.TreeHead.Size == 0 && r.TreeHead.Root != emptyRoot:
		return errors.New("a size-0 treeHead must carry the empty root")
	case r.Responses < 0 || r.Unreadable < 0:
		return errors.New("responses and unreadable are counts")
	case uint64(r.Responses)+uint64(r.Unreadable) > r.TreeHead.Size:
		return fmt.Errorf("%d responses and %d unreadable records do not fit in %d records", r.Responses, r.Unreadable, r.TreeHead.Size)
	}
	if r.Usage == nil {
		if r.Source != "" || r.Responses != 0 {
			return errors.New("source and responses are carried only with usage")
		}
		return nil
	}
	switch {
	case !slices.Contains(Sources, r.Source):
		return fmt.Errorf("source %q is not one of %v", r.Source, Sources)
	case len(r.Usage) == 0:
		return errors.New("usage is empty; records without usage carry no usage field")
	case r.Responses < len(r.Usage):
		return fmt.Errorf("%d responses cannot cover %d models", r.Responses, len(r.Usage))
	}
	for model, t := range r.Usage {
		if usagecount.ModelName(model) != model {
			return fmt.Errorf("usage model %q is not a model name", model)
		}
		for _, n := range []int64{t.Input, t.Output, t.CacheRead, t.CacheWrite} {
			if n < 0 || n > maxNumber {
				return fmt.Errorf("usage of %s holds %d, not a count below 2^53", model, n)
			}
		}
		if t == (usagecount.Tokens{}) {
			return fmt.Errorf("usage of %s is all zero; a model with no usage is absent", model)
		}
	}
	return nil
}
