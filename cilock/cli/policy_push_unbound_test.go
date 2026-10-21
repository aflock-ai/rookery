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

package cli

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

// TestPolicyPush_WarnsOnStderrThatTheReleaseGatesNothing pins #9097 item 4:
// push never binds, so the release it creates gates nothing until a bind. A
// caller that checks only the exit code and keeps stderr must still be told.
// The warning goes to stderr, not stdout, and the exit stays 0 because push
// then bind is a legitimate two-step flow.
func TestPolicyPush_WarnsOnStderrThatTheReleaseGatesNothing(t *testing.T) {
	srv := newPolicyTestServer(t, func(q string, _ map[string]any, w http.ResponseWriter) bool {
		switch {
		case strings.Contains(q, "CilockDsseByGitoid"):
			_, _ = io.WriteString(w, `{"data":{"dsses":{"edges":[{"node":{"id":"dsse-uuid-1"}}]}}}`)
		case strings.Contains(q, "CilockPolicyDefByName"):
			_, _ = io.WriteString(w, `{"data":{"policyDefinitions":{"edges":[{"node":{"id":"def-1","name":"supply-chain"}}]}}}`)
		case strings.Contains(q, "CilockCreatePolicyRelease"):
			_, _ = io.WriteString(w, `{"data":{"createPolicyRelease":{"id":"rel-1","tag":"v3"}}}`)
		default:
			return false
		}
		return true
	})
	stubSession(t, srv.URL)
	installFakeUploader(t, &fakeUploader{gitoid: "g"})
	file := writeSignedPolicyFile(t, t.TempDir(), 1)

	cmd := PolicyPushCmd()
	var stdout, stderr bytes.Buffer
	cmd.SetArgs([]string{"-f", file, "-d", "supply-chain", "-t", "v3", "--platform-url", srv.URL})
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	if err := cmd.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("push must still exit 0 for an unbound release: %v\nstdout:\n%s\nstderr:\n%s", err, stdout.String(), stderr.String())
	}

	want := `warning: release "v3" of "supply-chain" is bound to no product, so it gates nothing until you bind it`
	if !strings.Contains(stderr.String(), want) {
		t.Fatalf("stderr does not say the release gates nothing; want %q\nstderr:\n%s", want, stderr.String())
	}
	if strings.Contains(stdout.String(), "gates nothing") {
		t.Fatalf("the unbound warning belongs on stderr, not stdout:\n%s", stdout.String())
	}
}
