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

// Package sandbox runs one policy evaluation in a child process with a hard
// memory cap, so an evaluation that outgrows its budget is a typed refusal
// (Refusal, code "memory") and never an OOM kill of the whole verifier and
// never an admit.
//
// The package depends on nothing in the policy package: the seam adapter in
// policy maps Refusal to ErrRegoEvaluationRefused{Code: Refusal.Code}.
// Protocol and design record: docs/design/planned/verifier-sandbox.md.
package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

// Request is everything the child needs. It carries a PATH to the verified
// bytes, never the bytes: the parent holds no copy of the evidence it handed
// off, so a 4 GiB pod does not pay for the evidence twice.
type Request struct {
	// InputPath is a file holding the verified evidence bytes.
	InputPath string `json:"inputPath"`
	// InputSHA256 is the hex digest of those bytes as this process verified
	// them. The child hashes what it reads and refuses on a mismatch, so the
	// child evaluates the bytes whose signature was checked (I3), not
	// whatever the name points at by then.
	InputSHA256   string `json:"inputSha256"`
	PolicyDigest  string `json:"policyDigest"`
	PredicateType string `json:"predicateType"`
	// Spec is opaque to this package (the policy modules, options). Small.
	Spec json.RawMessage `json:"spec,omitempty"`
}

// Result mirrors the seam's EvalResult: deny messages in emitted order and
// strict-probe findings.
type Result struct {
	Deny    []string `json:"deny"`
	Missing []string `json:"missing"`
}

// Runner is what the seam wraps: any backend can sit behind it.
type Runner interface {
	Run(ctx context.Context, req Request) (Result, error)
}

// Func is the evaluation the child runs. It reads req.InputPath through
// OpenInput, which enforces InputSHA256.
type Func func(ctx context.Context, req Request) (Result, error)

// Refusal codes. memory, timeout and cancelled are the codes
// ErrRegoEvaluationRefused already has. "sandbox" is new: the child died,
// spoke out of protocol, or could not be measured, so there is no verdict.
const (
	CodeMemory    = "memory"
	CodeTimeout   = "timeout"
	CodeCancelled = "cancelled"
	CodeSandbox   = "sandbox"
)

// Refusal means the evaluation produced no verdict. It is never an admit.
type Refusal struct {
	Code   string
	Detail string
	cause  error
}

func (r *Refusal) Error() string {
	if r.Detail == "" {
		return "rego evaluation refused: " + r.Code
	}
	return "rego evaluation refused: " + r.Code + ": " + r.Detail
}
func (r *Refusal) Unwrap() error { return r.cause }

func refuse(code string, cause error, format string, a ...any) *Refusal {
	return &Refusal{Code: code, Detail: fmt.Sprintf(format, a...), cause: cause}
}

// EvalError is an ordinary evaluation error the child reported (a policy that
// does not parse, an engine error): the error class today's in-process path
// returns as a plain error, not a refusal.
type EvalError struct{ Msg string }

func (e *EvalError) Error() string { return e.Msg }

// IsRefusal reports whether err is a Refusal and returns it.
func IsRefusal(err error) (*Refusal, bool) {
	var r *Refusal
	ok := errors.As(err, &r)
	return r, ok
}

// WorkerArg is the first argument that puts a binary in worker mode. cilock
// and judge-api re-exec themselves with it; the argument is never a user
// facing command.
const WorkerArg = "__policy-eval-worker"

// OvershootMargin is the headroom to leave between Cap and what the
// container can actually give, for hosts where the parent only polls: the
// child gets past Cap by about allocation rate x (poll + sample + kill
// latency). Measured worst case 156 MiB over a 1 GiB cap at about 5 GB/s on a
// loaded 12+ core mint worker (design doc, "Measured"), so the margin is the
// larger of 256 MiB and a fifth of the cap.
func OvershootMargin(capBytes uint64) uint64 {
	return max(256<<20, capBytes/5)
}

// CapFor returns the Cap to configure inside a container with podLimit bytes,
// when the verifier parent itself holds parentFootprint: podLimit minus the
// parent minus the overshoot margin. ok is false when nothing is left, in
// which case the caller must not sandbox (and must not pretend it did).
func CapFor(podLimit, parentFootprint uint64) (capBytes uint64, ok bool) {
	for c := podLimit; c > 0; {
		need := parentFootprint + c + OvershootMargin(c)
		if need <= podLimit {
			return c, true
		}
		over := need - podLimit
		if over >= c {
			return 0, false
		}
		c -= over
	}
	return 0, false
}
