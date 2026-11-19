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
	"errors"
	"sort"

	"github.com/aflock-ai/rookery/attestation/policy"
)

// DenialStep is a refused step and the text of every rejection it recorded.
type DenialStep struct {
	Step       string   `json:"step"`
	Rejections []string `json:"rejections"`
}

// DenialExternal is a refused or missing required external and the text of
// each candidate refusal (for a missing one, the not-found error itself).
type DenialExternal struct {
	External string   `json:"external"`
	Refusals []string `json:"refusals"`
}

// denialSteps lists every step with no passed collection, by name, with each
// rejection's text as recorded: no classification, no deduplication.
func denialSteps(steps map[string]policy.StepResult) []DenialStep {
	names := make([]string, 0, len(steps))
	for name, result := range steps {
		if len(result.Passed) == 0 {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	out := make([]DenialStep, 0, len(names))
	for _, name := range names {
		d := DenialStep{Step: name, Rejections: []string{}}
		for _, rc := range steps[name].Rejected {
			if rc.Reason != nil {
				d.Rejections = append(d.Rejections, rc.Reason.Error())
			}
		}
		out = append(out, d)
	}
	return out
}

// denialExternals finds every typed refused or missing required external in
// the verify error, Unwrap() []error included, sorted by name (stable, so
// one external reached twice keeps both, in order).
func denialExternals(err error) []DenialExternal {
	var out []DenialExternal
	var walk func(e error)
	walk = func(e error) {
		if e == nil {
			return
		}
		switch x := e.(type) {
		case policy.ErrExternalAttestationRejected:
			out = append(out, rejectedExternal(x))
			return
		case *policy.ErrExternalAttestationRejected:
			out = append(out, rejectedExternal(*x))
			return
		case policy.ErrMissingExternalAttestation:
			out = append(out, DenialExternal{External: x.Name, Refusals: []string{x.Error()}})
			return
		case *policy.ErrMissingExternalAttestation:
			out = append(out, DenialExternal{External: x.Name, Refusals: []string{x.Error()}})
			return
		}
		if m, ok := e.(interface{ Unwrap() []error }); ok {
			for _, c := range m.Unwrap() {
				walk(c)
			}
			return
		}
		walk(errors.Unwrap(e))
	}
	walk(err)
	sort.SliceStable(out, func(i, j int) bool { return out[i].External < out[j].External })
	return out
}

func rejectedExternal(e policy.ErrExternalAttestationRejected) DenialExternal {
	d := DenialExternal{External: e.Name, Refusals: make([]string, 0, len(e.Rejections))}
	for _, r := range e.Rejections {
		if r != nil {
			d.Refusals = append(d.Refusals, r.Error())
		}
	}
	return d
}
