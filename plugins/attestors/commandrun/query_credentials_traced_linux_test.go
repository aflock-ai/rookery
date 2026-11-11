// jade:ring local
//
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

package commandrun

import (
	"path"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
)

// A traced descendant's argv is read from the kernel and signed in
// Cmdlines[]. Its presigned URL is not in cmd: the shell builds it, so only
// the traced exec sees the whole credential.
func TestTracedExecArgvRedactsURLQueryCredentials(t *testing.T) {
	const secret = "q7secret-traced"
	script := `s=` + secret + `; exec /bin/true "https://b.s3.amazonaws.com/x?X-Amz-Signature=q7$s&X-Amz-Expires=900"`
	actx, err := attestation.NewContext("query-credentials-traced", []attestation.Attestor{}, attestation.WithWorkingDir(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	rc := New(WithCommand([]string{"/bin/sh", "-c", script}), WithTracing(true), WithSilent(true))
	if err := rc.Attest(actx); err != nil {
		t.Fatalf("attest: %v", err)
	}
	found := false
	for _, p := range rc.Processes {
		if strings.Contains(p.Cmdline, "q7"+secret) {
			t.Errorf("pid %d Cmdline signs the credential: %q", p.ProcessID, p.Cmdline)
		}
		// Only the /bin/true exec counts: the sh -c parent's own argv holds the same redacted text.
		if path.Base(p.Program) == "true" && strings.Contains(p.Cmdline, "X-Amz-Signature=******&X-Amz-Expires=900") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no traced process recorded the redacted exec argv; processes: %+v", rc.Processes)
	}
	body, _, err := MarshalV02WithSections(rc.ToV02())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "q7"+secret) {
		t.Error("the traced credential leaked into the signed v0.2 predicate body")
	}
}
