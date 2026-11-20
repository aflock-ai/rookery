// jade:ring local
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

//go:build linux || darwin

package main

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/policy/sandbox"
)

// A worker with no backend wired must refuse, never answer: this is the
// fail-closed default until the EvalBackend seam wires sandboxEval. It also
// measures what re-exec of the full cilock binary (every attestor registered)
// costs for the smallest possible evaluation.
func TestSandboxWorkerRefusesWithoutBackend(t *testing.T) {
	sb, err := sandbox.New(sandbox.Config{
		Exe: os.Args[0], Args: []string{sandbox.WorkerArg}, Cap: 2 << 30, Timeout: 60 * time.Second, Logf: t.Logf,
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		res, st, err := sb.RunWithStats(context.Background(), sandbox.Request{PredicateType: "x"})
		r, ok := sandbox.IsRefusal(err)
		if !ok || r.Code != sandbox.CodeSandbox || len(res.Deny)+len(res.Missing) != 0 {
			t.Fatalf("want sandbox refusal and no verdict, got %+v %v", res, err)
		}
		t.Logf("run %d: wall %s, spawn-to-verdict %s, peak %d MiB (cilock test binary; microbenchmark, not a result)",
			i, st.Wall, st.SpawnToVerdict, st.ChildPeakRSS>>20)
	}
}
