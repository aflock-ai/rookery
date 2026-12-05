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

package policyinput

import (
	"errors"
	"fmt"
)

// DeclaredWorkType says what a commit is for. Subject: commit:<sha>. Signed by
// the agent's session identity. Informative: no policy decision reads it.
const DeclaredWorkType = "https://testifysec.com/attestations/declared-work/v0.1"

// WorkKind is what one work item is.
type WorkKind string

const (
	WorkIssue WorkKind = "issue"
	WorkTask  WorkKind = "task"
	// WorkNone says the commit is for no tracked work. Its ref is "none" and
	// it is the only item.
	WorkNone WorkKind = "none"
)

// WorkRefNone is the ref of a WorkNone item.
const WorkRefNone = "none"

// Work is one thing the commit is for. Ref is a tracker key (#24850, ENG-123)
// or a task id; it is an attribute, never a link key.
type Work struct {
	Kind    WorkKind `json:"kind"`
	Ref     string   `json:"ref"`
	Tracker string   `json:"tracker,omitempty"`
}

// DeclaredWork is the declared-work/v0.1 predicate.
type DeclaredWork struct {
	Work    []Work  `json:"work"`
	Session string  `json:"session,omitempty"`
	Tool    *Tool   `json:"tool,omitempty"`
	Content Content `json:"content"`
}

// Validate checks every field and reports the first problem.
func (p DeclaredWork) Validate() error {
	if len(p.Work) == 0 {
		return errors.New("work names nothing; use one item of kind none")
	}
	for i, w := range p.Work {
		switch {
		case w.Kind != WorkIssue && w.Kind != WorkTask && w.Kind != WorkNone:
			return fmt.Errorf("work %d kind %q is not issue, task or none", i, w.Kind)
		case w.Ref == "":
			return fmt.Errorf("work %d has no ref", i)
		case w.Kind == WorkNone && w.Ref != WorkRefNone:
			return fmt.Errorf("work %d is kind none, so its ref is %q, not %q", i, WorkRefNone, w.Ref)
		case w.Kind == WorkNone && len(p.Work) > 1:
			return errors.New("work of kind none is the only item")
		}
	}
	if err := p.Tool.validate(); err != nil {
		return err
	}
	return validateContent(p.Content)
}

// ParseDeclaredWork decodes a declared-work/v0.1 predicate strictly and
// validates it.
func ParseDeclaredWork(raw []byte) (DeclaredWork, error) {
	var p DeclaredWork
	if err := decodeStrict(raw, &p); err != nil {
		return DeclaredWork{}, fmt.Errorf("declared-work predicate: %w", err)
	}
	if err := p.Validate(); err != nil {
		return DeclaredWork{}, fmt.Errorf("declared-work predicate: %w", err)
	}
	return p, nil
}
