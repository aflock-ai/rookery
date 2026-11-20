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

package main

import (
	"context"
	"os"

	"github.com/aflock-ai/rookery/attestation/policy/sandbox"
)

// A cilock started with sandbox.WorkerArg is a policy-evaluation worker for a
// verifier parent (docs/design/planned/verifier-sandbox.md). init runs after
// every attestor registered itself, so the worker has the same factory table
// the parent verified with (I4), and before cobra sees the arguments, so the
// argument is not a user command.
func init() {
	if len(os.Args) > 1 && os.Args[1] == sandbox.WorkerArg {
		sandbox.WorkerMain(sandboxEval)
	}
}

// sandboxEval is wired to the EvalBackend seam when it lands. Until then it
// refuses: a worker with nothing to run must never answer.
func sandboxEval(context.Context, sandbox.Request) (sandbox.Result, error) {
	return sandbox.Result{}, &sandbox.Refusal{Code: sandbox.CodeSandbox, Detail: "no evaluation backend wired into this worker"}
}
