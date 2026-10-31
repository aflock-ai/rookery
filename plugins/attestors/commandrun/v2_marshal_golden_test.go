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

package commandrun

import (
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// TestV02_MarshalJSON_BytesAreFrozen pins the exact predicate bytes
// MarshalJSON signs. The round-trip, fuzz and section tests compare decoded
// values, so a change to key order, interning order or whitespace passes all
// of them while changing every signature. A refactor of the v0.2 encoder must
// leave these digests alone; a deliberate wire change updates them in the
// same diff, and says so.
func TestV02_MarshalJSON_BytesAreFrozen(t *testing.T) {
	cases := []struct {
		name string
		rc   func() *CommandRun
		want string
	}{
		{"empty", func() *CommandRun { return New() }, "2e0aa1b29f4027be2b6e9cd59c89dde188033dbe815ab0b9e39549a8a68f8b35"},
		{"rich", goldenCommandRun, "af3e3ad8f675b5e932e9036e85e314528940c074875b108d6bcebb2ea309d128"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := tc.rc().MarshalJSON()
			if err != nil {
				t.Fatalf("MarshalJSON: %v", err)
			}
			sum := sha256.Sum256(out)
			if got := hex.EncodeToString(sum[:]); got != tc.want {
				t.Fatalf("predicate bytes changed: sha256 %s, want %s\n%s", got, tc.want, out)
			}
		})
	}
}

// goldenCommandRun is richCommandRun plus every top-level field the v0.2
// encoder writes that richCommandRun leaves empty (scripts, program, the
// signed meta flags), with paths and digests shared across processes so the
// intern tables dedup and their order is exercised.
func goldenCommandRun() *CommandRun {
	rc := richCommandRun()
	sha := func(c string) cryptoutil.DigestSet {
		return cryptoutil.DigestSet{{Hash: crypto.SHA256}: strings.Repeat(c, 64)}
	}
	rc.keyGuard = &V02KeyGuard{Applied: true, YamaPtraceScope: 1, Note: "golden"}
	rc.childEnv = &V02ChildEnv{CIOIDCCredentials: "scrubbed", Scrubbed: []string{"ACTIONS_ID_TOKEN_REQUEST_TOKEN"}}
	rc.argvKept = &V02ArgvKept{Declared: []string{"-o"}, CmdIndexes: []int{2}}
	rc.Scripts = []ScriptRef{{
		Path:      "/home/u/build.sh",
		Role:      RoleInterpreterOperand,
		Digest:    sha("a"),
		SizeBytes: 42,
	}}
	rc.Program = &ProgramRef{
		Lookup:           ProgramLookupPathSearch,
		Path:             "/usr/local/go/bin/go",
		RealPath:         "/usr/local/go/bin/go",
		RealPathSource:   RealPathFromProcFD,
		Digest:           sha("b"),
		SizeBytes:        1234,
		Checkout:         ProgramCheckout{Relation: CheckoutUnknown, Reason: checkoutReasonNotComputed},
		ExecutionBinding: ScriptBindingUnverified,
		BindingReason:    programReasonNotBound,
	}
	rc.Processes = append(rc.Processes, ProcessInfo{
		Program:   "/usr/bin/ld",
		ProcessID: 1002,
		ParentPID: 1000,
		Comm:      "go", // shared comm
		Cmdline:   "go build -o app .",
		OpenedFiles: map[string]cryptoutil.DigestSet{
			"/home/u/main.go": sha("c"), // shared path, new digest
			"/usr/lib/crt1.o": sha("d"),
		},
		FsVerityDigests: map[string]string{"/usr/lib/crt1.o": "sha256:feed", "/home/u/app": "sha256:beef"},
		UnhashedOpens:   []UnhashedOpen{{Path: "/home/u/main.go", Reason: "raced"}, {Path: "/tmp/z", Reason: "gone"}},
	})
	return rc
}
