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

package workspaceremote

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/invopop/jsonschema"
)

// The attestation `cilock run --remote` puts in the agent's collection in the
// place command-run takes for a local run (C6E-D3). It is built only by the
// run command, which holds the Config; it is not offered to -a.
const (
	Name    = "workspace-remote"
	Type    = "https://aflock.ai/attestations/workspace-remote/v0.1"
	RunType = attestation.ExecuteRunType
)

// Attestor runs the step remotely when the workflow reaches its execute
// phase, and records what it observed.
type Attestor struct {
	Result
	cfg        Config
	target     NodeTarget
	logs       io.Writer
	ignoreExit bool
}

// NewAttestor returns the attestor for one remote run of t, copying the
// step's output to logs. With ignoreExit a non-zero step exit is recorded and
// not returned as a failure, as --ignore-command-exit-code does for
// command-run.
func NewAttestor(c Config, t NodeTarget, logs io.Writer, ignoreExit bool) *Attestor {
	return &Attestor{cfg: c, target: t, logs: logs, ignoreExit: ignoreExit}
}

func (a *Attestor) Name() string                 { return Name }
func (a *Attestor) Type() string                 { return Type }
func (a *Attestor) RunType() attestation.RunType { return RunType }
func (a *Attestor) Schema() *jsonschema.Schema   { return jsonschema.Reflect(&a.Result) }

// MarshalJSON is the predicate: the Result alone.
func (a *Attestor) MarshalJSON() ([]byte, error) { return json.Marshal(a.Result) }

// Attest runs the step. A step that ran and exited non-zero is an observed
// outcome: the predicate stays in the signed collection and the run still
// fails (attestation.DetectionError), as command-run does.
func (a *Attestor) Attest(ctx *attestation.AttestationContext) error {
	cctx := ctx.Context()
	job, err := (&Compute{Config: a.cfg}).Start(cctx, &a.target, LaunchSpec{})
	if err != nil {
		return err
	}
	defer func() { _ = job.Kill(cctx) }()
	if _, err := io.Copy(orDiscard(a.logs), job.Log()); err != nil {
		// Nobody reads the log any more, so the link reader would block on
		// the next frame: end the job before anything waits on it.
		_ = job.Kill(cctx)
		a.Result = *job.Result()
		return fmt.Errorf("workspaceremote: writing the step's output: %w", err)
	}
	_, err = job.Collect(cctx)
	a.Result = *job.Result()
	if err != nil && !errors.Is(err, ErrUnsigned) {
		return err
	}
	if a.ExitCode != 0 && !a.ignoreExit {
		return attestation.NewDetectionError(fmt.Sprintf("remote step %q exited with status %d", a.Step, a.ExitCode))
	}
	return nil
}
