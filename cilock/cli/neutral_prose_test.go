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
	"regexp"
	"testing"

	"github.com/stretchr/testify/require"
)

// agentAddressed matches prose that talks to a coding agent about its user
// ("Ask your human to ...", "Your human signs in ..."). Tool output shaped
// like that is what prompt-injection defenses flag (#14624), so the enroll
// and publish ceremonies speak to whoever reads them, person or agent.
var agentAddressed = regexp.MustCompile(`(?i)\b(your human|ask your|tell your|have them)\b`)

func requireReaderAgnostic(t *testing.T, what, text string) {
	t.Helper()
	if m := agentAddressed.FindString(text); m != "" {
		t.Fatalf("%s addresses an agent (%q):\n%s", what, m, text)
	}
}

func TestEnrollAndPublishHelpIsReaderAgnostic(t *testing.T) {
	for _, args := range [][]string{{"enroll", "agent", "--help"}, {"policy", "publish", "--help"}} {
		stdout, _, err := executeCmdOutput(args...)
		require.NoError(t, err)
		requireReaderAgnostic(t, args[0]+" "+args[1]+" --help", stdout)
	}
}

func TestEnrollDevicePromptIsReaderAgnostic(t *testing.T) {
	p := deviceEnrollPrompt("ABCD-EFGH", "https://platform.example.com/device", "https://platform.example.com/device?code=ABCD-EFGH")
	require.Contains(t, p, "ABCD-EFGH")
	require.Contains(t, p, "A person signs in, reviews what is being enrolled, and confirms with a passkey.")
	requireReaderAgnostic(t, "the device prompt", p)
}

func TestEnrolledSignerLineIsReaderAgnostic(t *testing.T) {
	require.Equal(t, "`cilock run` against this platform now signs as this agent principal, not as a person's login session.\n", enrolledSignerLine)
	requireReaderAgnostic(t, "the enrolled line", enrolledSignerLine)
}

func TestPublishApprovalPromptIsReaderAgnostic(t *testing.T) {
	var b bytes.Buffer
	writePublishApprovalPrompt(&b, "https://platform.example.com/device", "WXYZ-1234")
	out := b.String()
	require.Contains(t, out, "Approval needed: a person opens this URL on any machine with a browser (this host needs none), enters the code and approves the publish:\n")
	require.Contains(t, out, "https://platform.example.com/device")
	require.Contains(t, out, "code: WXYZ-1234")
	requireReaderAgnostic(t, "the publish approval prompt", out)
}
