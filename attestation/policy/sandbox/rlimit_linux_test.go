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

//go:build linux

package sandbox

import (
	"os"
	"os/exec"
	"strconv"
	"testing"
)

// TestRLIMITASMeasure records why the design does not use RLIMIT_AS: the Go
// runtime reserves address space far beyond what it uses, so a cap that would
// be generous in RSS terms kills a process that has allocated almost nothing.
// It asserts nothing about Go; it records the outcome per cap in the log
// (design doc, "Rejected: RLIMIT_AS"). Not a benchmark.
func TestRLIMITASMeasure(t *testing.T) {
	if os.Getenv("SBX_ROLE") == "rlimit-child" {
		return
	}
	for _, capMiB := range []uint64{64, 256, 1024, 4096} {
		env := append(os.Environ(), "SBX_ROLE=rlimit-child")
		// Set the limit on the child only, through the shell's ulimit.
		sh := exec.Command("sh", "-c", "ulimit -v "+strconv.FormatUint(capMiB<<10, 10)+"; exec \"$0\" \"$@\"", os.Args[0], "-test.run=^TestRLIMITASChild$")
		sh.Env = env
		out, err := sh.CombinedOutput()
		head := string(out)
		if len(head) > 160 {
			head = head[:160]
		}
		t.Logf("RLIMIT_AS %5d MiB, child touches 32 MiB: err=%v out=%q", capMiB, err, head)
	}
}

func TestRLIMITASChild(t *testing.T) {
	if os.Getenv("SBX_ROLE") != "rlimit-child" {
		t.Skip("helper")
	}
	b := make([]byte, 32<<20)
	for i := 0; i < len(b); i += 4096 {
		b[i] = 1
	}
	os.Stdout.WriteString("child ok\n")
}
