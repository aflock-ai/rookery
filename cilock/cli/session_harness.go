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
	"fmt"
	"os"

	"github.com/aflock-ai/rookery/cilock/agentevent"
	alpsevidence "github.com/aflock-ai/rookery/plugins/attestors/alps-evidence"
)

// maxHarnessAncestors bounds the parent walk; a real process tree is a few
// dozen deep at most.
const maxHarnessAncestors = 64

// harnessBinaries are the harness binaries the ancestry walk knows, by the
// alps-evidence provider that identifies each, with the adapter name it
// answers. opencode has no session variable here, so naming it makes
// HarnessFromEnv refuse rather than skip past it to an outer harness.
var harnessBinaries = []struct {
	match   func(alpsevidence.ProcessInfo) alpsevidence.MatchResult
	adapter string
}{
	{alpsevidence.ClaudeCodeProvider{}.Match, agentevent.AdapterClaudeCode},
	{alpsevidence.CodexProvider{}.Match, agentevent.AdapterCodex},
	{alpsevidence.OpenCodeProvider{}.Match, alpsevidence.OpenCodeProvider{}.Product()},
}

// readProcess reads one process's kernel state; tests replace it with a
// fixed process table so a verdict never depends on the harness the test
// runner itself happens to run under.
var readProcess = alpsevidence.NewOSProcessSource().ReadProcess

// harnessFromEnv is agentevent.HarnessFromEnv for this process, deciding a
// nested harness from this process's own ancestry.
func harnessFromEnv() (adapter, harness string, err error) {
	return agentevent.HarnessFromEnv(os.Getenv, func() (string, error) {
		return nearestHarness(readProcess, os.Getpid())
	})
}

// nearestHarness walks pid's parent chain, through the same process reads the
// alps-evidence attestor signs on linux and darwin, and names the adapter of
// the nearest ancestor that is a known harness binary, or "" when the chain
// ends without one. A read that fails before a harness is found is an error,
// never "no harness": the walk did not see the rest of the chain.
func nearestHarness(read func(int) (alpsevidence.ProcessInfo, error), pid int) (string, error) {
	self, err := read(pid)
	if err != nil {
		return "", fmt.Errorf("reading process %d: %w", pid, err)
	}
	seen := map[int]bool{pid: true}
	for next := self.PPID; next > 0 && !seen[next] && len(seen) <= maxHarnessAncestors; {
		seen[next] = true
		p, err := read(next)
		if err != nil {
			return "", fmt.Errorf("reading ancestor process %d: %w", next, err)
		}
		for _, h := range harnessBinaries {
			if h.match(p).Matched {
				return h.adapter, nil
			}
		}
		next = p.PPID
	}
	return "", nil
}
