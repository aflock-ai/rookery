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

package commandrun

import (
	"encoding/json"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
)

// A presigned URL carries its credential in the query, not the userinfo, so
// the userinfo scrub kept `curl 'https://…?X-Amz-Signature=…'` whole in cmd,
// stdout and stderr. None of these secrets is in the environment, so the
// name-based scrub cannot be what removes them.
func TestAttestRedactsURLQueryCredentialsFromOutputAndArgv(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX shell")
	}
	const (
		stdoutSecret = "q1secret-stdout"
		stderrSecret = "q2secret-stderr"
		argvSecret   = "q3secret-argv"
		credSecret   = "AKIAQ4SECRETCRED"
	)
	script := `echo "GET https://b.s3.amazonaws.com/x?X-Amz-Credential=` + credSecret + `&X-Amz-Signature=` + stdoutSecret + ` 200"; ` +
		`echo "next line kept"; ` +
		`echo "curl 'https://h.example.com/x?token=` + stderrSecret + `&id=1'" 1>&2`
	actx, err := attestation.NewContext("query-credentials", []attestation.Attestor{}, attestation.WithWorkingDir(t.TempDir()))
	if err != nil {
		t.Fatalf("NewContext: %v", err)
	}
	rc := New(
		WithCommand([]string{"sh", "-c", script, "curl",
			"https://b.s3.amazonaws.com/x?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=" + argvSecret,
			"--url=https://h.example.com/x?api_key=" + argvSecret + "&id=2",
		}),
		WithSilent(true),
	)
	if err := rc.Attest(actx); err != nil {
		t.Fatalf("Attest: %v", err)
	}

	secrets := []string{stdoutSecret, stderrSecret, argvSecret, credSecret}
	for _, secret := range secrets {
		if strings.Contains(rc.Stdout, secret) || strings.Contains(rc.Stderr, secret) {
			t.Errorf("recorded output still holds %q:\nstdout=%q\nstderr=%q", secret, rc.Stdout, rc.Stderr)
		}
		for i, a := range rc.Cmd {
			if strings.Contains(a, secret) {
				t.Errorf("recorded cmd[%d] still holds %q: %q", i, secret, a)
			}
		}
	}
	// In output a value ends at its line: the rest of that line goes with
	// it, the next line stays.
	if want := "GET https://b.s3.amazonaws.com/x?X-Amz-Credential=******&X-Amz-Signature=******\nnext line kept\n"; rc.Stdout != want {
		t.Errorf("Stdout = %q, want %q", rc.Stdout, want)
	}
	if want := "curl 'https://h.example.com/x?token=******&id=1'\n"; rc.Stderr != want {
		t.Errorf("Stderr = %q, want %q", rc.Stderr, want)
	}
	if want := "https://b.s3.amazonaws.com/x?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=******"; rc.Cmd[4] != want {
		t.Errorf("Cmd[4] = %q, want %q", rc.Cmd[4], want)
	}
	if want := "--url=https://h.example.com/x?api_key=******&id=2"; rc.Cmd[5] != want {
		t.Errorf("Cmd[5] = %q, want %q", rc.Cmd[5], want)
	}

	body, _, err := MarshalV02WithSections(rc.ToV02())
	if err != nil {
		t.Fatalf("MarshalV02WithSections: %v", err)
	}
	for _, secret := range secrets {
		if strings.Contains(string(body), secret) {
			t.Errorf("%q leaked into the signed v0.2 predicate body", secret)
		}
	}
}

// The traced-process sink, through the end-of-run pass: a descendant's
// Cmdline is built by procCmdline from /proc and read again as text.
func TestTracedCmdlinesRedactURLQueryCredentials(t *testing.T) {
	raw := "curl\x00-o\x00f\x00https://b.s3.amazonaws.com/x?X-Amz-Signature=q5secret-traced&X-Amz-Expires=900\x00"
	procs := []ProcessInfo{{ProcessID: 100, Cmdline: procCmdline(raw)}}
	redactProcessCmdlines(procs)
	if want := "curl -o f https://b.s3.amazonaws.com/x?X-Amz-Signature=******&X-Amz-Expires=900"; procs[0].Cmdline != want {
		t.Errorf("Cmdline = %q, want %q", procs[0].Cmdline, want)
	}
}

// keep-arg skips only the userinfo scrub ("Match rules",
// docs/design/commandrun-keep-arg.md): a declared string that also carries a
// query credential is kept as to its userinfo and still loses the credential.
func TestKeepArgDoesNotExemptAQueryCredential(t *testing.T) {
	const declared = "https://u:p@host/x?X-Amz-Signature=q6secret-kept"
	rc := keepArgRun(t, declared)
	rc.Cmd = []string{"curl", declared}
	rc.redactRecordedCommand()
	if want := []string{"curl", "https://u:p@host/x?X-Amz-Signature=******"}; !slices.Equal(rc.Cmd, want) {
		t.Errorf("cmd = %q, want %q", rc.Cmd, want)
	}
	if rc.argvKept == nil || !slices.Equal(rc.argvKept.CmdIndexes, []int{1}) {
		t.Errorf("argvKept = %+v, want cmdIndexes [1]", rc.argvKept)
	}
	// The record of the declaration is signed too.
	body, err := json.Marshal(rc)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "q6secret-kept") {
		t.Errorf("the declared query credential was signed: %s", body)
	}
}
