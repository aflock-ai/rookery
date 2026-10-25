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

// jade:ring local

package nodeunit

import (
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/stretchr/testify/require"
)

// The Seatbelt profile digest is pinned and published, like the plist's.
const goldenSeatbeltSHA256 = "934040407e18a86f9722124775ae5347e6a8ffb6f1fb3dbdd947faff79294572"

func TestSeatbeltProfileDigestIsPinnedAndPublished(t *testing.T) {
	require.Equal(t, goldenSeatbeltSHA256, SeatbeltProfileSHA256())
	require.Equal(t, []string{goldenSeatbeltSHA256}, nodeevidence.PublishedSeatbeltProfiles())
	require.True(t, nodeevidence.IsPublishedSeatbeltProfile(SeatbeltProfileSHA256()))
	require.False(t, nodeevidence.IsPublishedSeatbeltProfile(strings.Repeat("0", 64)))
}

// What M8 measured (cilockd-node-everywhere.md section 8.1): IP denied, one
// unix path allowed, the verifier's denied set denied. Each rule once, and
// no rule that would reopen what another closes.
func TestSeatbeltProfileIsWhatM8Measured(t *testing.T) {
	lines := []string{}
	for _, l := range strings.Split(SeatbeltProfile, "\n") {
		if l != "" && !strings.HasPrefix(l, ";") {
			lines = append(lines, l)
		}
	}
	want := make([]string, 0, 4+len(nodeevidence.RequiredDarwinDeniedPaths))
	want = append(want,
		"(version 1)",
		"(allow default)",
		"(deny network*)",
		`(allow network-outbound (remote unix-socket (path-regex #"^/private/var/db/cilockd-box/[a-z_][-a-z0-9_]*/sign\.sock$")))`,
	)
	for _, p := range nodeevidence.RequiredDarwinDeniedPaths {
		want = append(want, `(deny file-read* file-write* (literal "`+seatbeltPath(p)+`"))`)
	}
	require.Equal(t, want, lines)
	// The one allowed socket is the per-launch sign.sock in an agent's box
	// directory: not report.sock, not a start socket, not the node's own.
	require.Equal(t, 1, strings.Count(SeatbeltProfile, "(allow "+"network"))
	require.NotContains(t, SeatbeltProfile, "report.sock")
	require.NotContains(t, SeatbeltProfile, "start.sock")
}

// Seatbelt matches the resolved path, so /var/... is written /private/var/...
// (M2: a check on a symlink answers for its target).
func TestSeatbeltPathResolvesVar(t *testing.T) {
	require.Equal(t, "/private/var/run/docker.sock", seatbeltPath("/var/run/docker.sock"))
	require.Equal(t, "/Library/Keychains/System.keychain", seatbeltPath("/Library/Keychains/System.keychain"))
}

// On a Mac, sandbox-exec is the authority on whether the profile parses.
func TestSeatbeltProfileParses(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("sandbox-exec is macOS only")
	}
	out, err := exec.Command("/usr/bin/sandbox-exec", "-p", SeatbeltProfile, "/usr/bin/true").CombinedOutput()
	require.NoError(t, err, "sandbox-exec: %s", out)
}

// The sign.sock the darwin shim hands the agent is the one path the
// published profile lets it connect to, as Seatbelt resolves /var; ctl.sock,
// beside it, is not, so only the connection made before sandbox-exec reaches it.
func TestTheProfileAllowsTheDarwinSignSocketAndNotCtl(t *testing.T) {
	require.Contains(t, SeatbeltProfile, `(path-regex #"^/private/var/db/cilockd-box/[a-z_][-a-z0-9_]*/sign\.sock$")`)
	allow := regexp.MustCompile(`^/private/var/db/cilockd-box/[a-z_][-a-z0-9_]*/sign\.sock$`)
	require.True(t, allow.MatchString(seatbeltPath(DarwinSignSocket("agent1"))))
	require.False(t, allow.MatchString(seatbeltPath(DarwinCtlSocket("agent1"))))
}
