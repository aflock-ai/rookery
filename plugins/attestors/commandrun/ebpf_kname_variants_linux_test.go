// jade:ring local
// Copyright 2026 The Rookery Contributors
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

//go:build linux

package commandrun

import (
	"os"
	"os/exec"
	"regexp"
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/internal/hosttracing"
)

// The kernel names a mutation's object with the walk in the BPF hook, which
// comes in two copies (ebpf.selectKnameVariant): bpf_loop where the kernel
// has it, the in-line loop elsewhere. The TestEBPF kname tests above run with
// the kernel's own choice. This runs them again with the in-line walk
// forced, so on a kernel that has bpf_loop both copies pass the same tests
// (on one that does not, the second run is the same copy again).
func TestKnameTestsPassWithTheInlineWalkToo(t *testing.T) {
	if os.Getenv("CILOCK_DEV_KNAME_LOOP") != "" {
		t.Skip("this is the forced re-run itself")
	}
	hosttracing.SkipUnlessIsolated(t)
	cmd := exec.Command(os.Args[0], "-test.run", `^TestEBPF(Mutation|MountCrossing|Rename)`, "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), "CILOCK_DEV_KNAME_LOOP=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the kname tests fail with the in-line walk: %v\n%s", err, out)
	}
	passed := len(regexp.MustCompile(`(?m)^--- PASS: TestEBPF`).FindAll(out, -1))
	if passed == 0 {
		t.Skipf("the kname tests all skipped here (no eBPF?):\n%s", out)
	}
}
