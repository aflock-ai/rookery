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
	"runtime"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/stretchr/testify/require"
)

// The box plist template digest is pinned and published, as the Linux
// template's is: editing the template is a publication, so it is a red test
// until the published set says so too.
const goldenBoxPlistSHA256 = "9d3d29897f21ca19fa3b0ceaa96545d2bfd05fef38857f6791e29474627bb1f4"

func TestBoxPlistTemplateDigestIsPinnedAndPublished(t *testing.T) {
	require.Equal(t, goldenBoxPlistSHA256, BoxPlistTemplateSHA256())
	require.True(t, nodeevidence.IsPublishedPlistTemplate(BoxPlistTemplateSHA256()))
	require.Equal(t, []string{goldenBoxPlistSHA256}, nodeevidence.PublishedPlistTemplates())
	// The digest is over the template, placeholders unexpanded: a rendered
	// plist is never itself a published digest.
	rendered, err := RenderBoxPlist("agent1", 451)
	require.NoError(t, err)
	require.False(t, nodeevidence.IsPublishedPlistTemplate(sha256Hex([]byte(rendered))))
}

// M1: without SockPathOwner and SockPathMode launchd makes a root:daemon
// 0666 socket and any uid starts the box. The template must carry both, on
// its one socket, and nothing must start the box but that socket.
func TestBoxPlistTemplateAuthorisesOnlyTheNode(t *testing.T) {
	require.Equal(t, 1, strings.Count(BoxPlistTemplate, "<key>Sockets</key>"))
	require.Equal(t, 1, strings.Count(BoxPlistTemplate, "<key>SockPathName</key>"))
	require.Contains(t, BoxPlistTemplate, "<key>SockPathOwner</key>\n\t\t\t<integer>"+ownerPlaceholder+"</integer>")
	require.Contains(t, BoxPlistTemplate, "<key>SockPathMode</key>\n\t\t\t<integer>384</integer>") // 0600
	require.Contains(t, BoxPlistTemplate, "<key>RunAtLoad</key>\n\t<false/>")
	require.Contains(t, BoxPlistTemplate, "<key>KeepAlive</key>\n\t<false/>")
	for _, banned := range []string{"inetdCompatibility", "MachServices", "WatchPaths", "QueueDirectories",
		"StartInterval", "StartCalendarInterval", "StartOnMount", "GroupName", "<key>Program</key>", "SockServiceName", "SessionCreate"} {
		require.NotContains(t, BoxPlistTemplate, banned)
	}
	// Exactly the placeholders the design names: the agent (label suffix and
	// UserName, which B4 reads from the receipt) and the socket owner.
	require.Equal(t, 1, strings.Count(BoxPlistTemplate, ownerPlaceholder))
	require.Equal(t, 6, strings.Count(BoxPlistTemplate, agentPlaceholder))
	rest := strings.NewReplacer(agentPlaceholder, "", ownerPlaceholder, "").Replace(BoxPlistTemplate)
	require.NotContains(t, rest, "@", "a placeholder no test names was added")
}

// A4: the observer is the box's first process, so everything the box runs is
// its descendant, and the observer reports only to the node's socket.
func TestBoxPlistRunsTheObserverFirst(t *testing.T) {
	p, err := RenderBoxPlist("agent1", 451)
	require.NoError(t, err)
	require.Contains(t, p, "<key>ProgramArguments</key>\n\t<array>\n\t\t<string>"+DarwinObserverPath+"</string>\n"+
		"\t\t<string>--report-socket</string>\n\t\t<string>/var/db/cilockd-box/agent1/report.sock</string>\n"+
		"\t\t<string>--</string>\n\t\t<string>"+DarwinShimPath+"</string>\n")
	require.Contains(t, p, "<string>--report-socket</string>\n\t\t<string>"+DarwinReportSocket("agent1")+"</string>\n",
		"the observer connects back where the node listens")
	require.Contains(t, p, "<string>com.testifysec.cilock-agent.agent1</string>")
	require.Contains(t, p, "<key>UserName</key>\n\t<string>agent1</string>")
	require.Contains(t, p, "<string>/var/db/cilockd-box/agent1.start.sock</string>")
	require.Contains(t, p, "<integer>451</integer>")
	require.NotContains(t, p, "@")
}

// Nothing in the box runs as root: launchd starts a system job as root
// unless UserName names another account, so UserName must be there, once,
// and be the agent, and no key may hand the job root's group or a session.
// The observer needs no root (es_new_descendants_client, measured; see
// BoxPlistTemplate), so dropping UserName to "give it privilege" would run
// the shim and the agent as root.
func TestBoxPlistNeverRunsAsRoot(t *testing.T) {
	require.Equal(t, 1, strings.Count(BoxPlistTemplate, "<key>UserName</key>"))
	require.Contains(t, BoxPlistTemplate, "<key>UserName</key>\n\t<string>"+agentPlaceholder+"</string>")
	for _, banned := range []string{"GroupName", "InitGroups", "SessionCreate", "RootDirectory", "<string>root</string>", "<string>wheel</string>"} {
		require.NotContains(t, BoxPlistTemplate, banned)
	}
	_, err := RenderBoxPlist("root", 451)
	require.Error(t, err)
}

func TestBoxPathsAreTheVerifiersNames(t *testing.T) {
	label, err := BoxLabel("agent1")
	require.NoError(t, err)
	require.Equal(t, nodeevidence.LabelPrefix+"agent1", label)
	plist, _ := BoxPlistPath("agent1")
	require.Equal(t, "/Library/LaunchDaemons/com.testifysec.cilock-agent.agent1.plist", plist)
	sock, _ := BoxStartSocket("agent1")
	require.Equal(t, DarwinBoxDir+"/agent1.start.sock", sock)
	dir, _ := BoxAgentDir("agent1")
	require.Equal(t, DarwinBoxDir+"/agent1", dir)
}

// The receipt's profile names the box by label and user and both published
// digests, and its boundary digest is the one B4 recomputes.
func TestBoxProfileIsTheBoxTheVerifierRecomputes(t *testing.T) {
	p, err := BoxProfile("agent1")
	require.NoError(t, err)
	want := nodeevidence.ProfileSeatbelt{Kind: nodeevidence.ProfileKindLaunchdSeatbelt, Label: nodeevidence.LabelPrefix + "agent1",
		User: "agent1", PlistTemplateSHA256: goldenBoxPlistSHA256, SeatbeltSHA256: SeatbeltProfileSHA256()}
	want.BoundarySHA256, err = nodeevidence.BoundaryDigestV5(want)
	require.NoError(t, err)
	require.Equal(t, want, p)
	require.True(t, nodeevidence.IsPublishedPlistTemplate(p.PlistTemplateSHA256))
	require.True(t, nodeevidence.IsPublishedSeatbeltProfile(p.SeatbeltSHA256))

	_, err = BoxProfile("root")
	require.Error(t, err)
}

// The agent name lands inside XML and in paths, so every name the pattern
// refuses is refused here, and a root socket owner is refused outright.
func TestRenderBoxPlistRefuses(t *testing.T) {
	for _, user := range []string{"", "root", "nobody", NodeUser, NoAgentUser, "Agent", "a<b", "a&b", "a/b", "../x",
		"a b", "a\"b", "-a", strings.Repeat("a", 33), "agent\n"} {
		_, err := RenderBoxPlist(user, 451)
		require.Error(t, err, "user %q", user)
		for _, f := range []func(string) (string, error){BoxLabel, BoxPlistPath, BoxStartSocket, BoxAgentDir} {
			_, err := f(user)
			require.Error(t, err, "user %q", user)
		}
	}
	for _, uid := range []int{0, -1, -2} {
		_, err := RenderBoxPlist("agent1", uid)
		require.Error(t, err, "uid %d", uid)
	}
}

// On a Mac, plutil(1) is the authority on whether launchd can read the file.
func TestBoxPlistLintsWithPlutil(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("plutil is macOS only")
	}
	p, err := RenderBoxPlist("agent1", 451)
	require.NoError(t, err)
	cmd := exec.Command("/usr/bin/plutil", "-lint", "-")
	cmd.Stdin = strings.NewReader(p)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "plutil -lint: %s", out)
}
