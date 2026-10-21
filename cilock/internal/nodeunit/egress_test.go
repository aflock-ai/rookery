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
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Pinned like goldenTemplateSHA256: editing a profile-v2 unit is a red test.
const (
	goldenAgentV2SHA256 = "9c57eb9f771d3003a31031377d8183247278c28283f31feb58cbe9419e7f004e"
	goldenSocketSHA256  = "0c1b6c9c9f2db21ea03e7f97a6c03ba1a4b3aedd52bd8f6aa40a9fb2ef7a1085"
	goldenServiceSHA256 = "bd505abf57eaa3630b943e04b5bc5bf74585735f381b8de13ff3d17e828b3345"
)

func directivesOf(t *testing.T, unit string) map[string][]string {
	t.Helper()
	dirs, err := parseDirectives([]byte(unit))
	require.NoError(t, err, "every profile-v2 unit parses as NewProfile will hash it")
	out := map[string][]string{}
	for _, d := range dirs {
		out[d.Section+"."+d.Key] = append(out[d.Section+"."+d.Key], d.Value)
	}
	return out
}

func TestEgressUnitsArePinnedAndNotPublished(t *testing.T) {
	for path, body := range map[string]string{TemplatePath: AgentTemplateV2, EgressSocketPath: EgressSocketTemplate, EgressServicePath: EgressServiceTemplate} {
		require.Equal(t, egressTemplates[path], sha256Hex([]byte(body)), path)
		require.False(t, IsPublishedTemplate(sha256Hex([]byte(body))), "%s must not be launchable or creditable before B10", path)
	}
	require.Equal(t, []string{goldenAgentV2SHA256, goldenSocketSHA256, goldenServiceSHA256},
		[]string{egressTemplates[TemplatePath], egressTemplates[EgressSocketPath], egressTemplates[EgressServicePath]})
	require.True(t, IsPublishedTemplate(TemplateSHA256()), "v1 stays published")
}

// The v2 agent template is the v1 template plus exactly the egress wiring:
// nothing in the v1 sandbox is lost or loosened beyond the address families.
func TestAgentTemplateV2IsV1PlusTheEgressWiring(t *testing.T) {
	v1, v2 := strings.Split(Template, "\n"), strings.Split(AgentTemplateV2, "\n")
	var added, removed []string
	for _, l := range v2 {
		if !slices.Contains(v1, l) {
			added = append(added, l)
		}
	}
	for _, l := range v1 {
		if !slices.Contains(v2, l) {
			removed = append(removed, l)
		}
	}
	require.Equal(t, []string{"Description=cilock sandboxed agent session %i", "RestrictAddressFamilies=AF_UNIX"}, removed)
	require.Equal(t, []string{
		"Description=cilock sandboxed agent session %i (egress profile v2)",
		"Requires=cilock-egress@%i.service",
		"After=cilock-egress@%i.service",
		"JoinsNamespaceOf=cilock-egress@%i.socket",
		"RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
		"Environment=HTTPS_PROXY=http://127.0.0.1:3128 https_proxy=http://127.0.0.1:3128",
	}, added)
	d := directivesOf(t, AgentTemplateV2)
	require.Equal(t, []string{"yes"}, d["Service.PrivateNetwork"])
	require.Equal(t, []string{"exec"}, d["Service.Type"])
}

func TestEgressSocketDefinesTheJoinedNamespaces(t *testing.T) {
	d := directivesOf(t, EgressSocketTemplate)
	for k, want := range map[string]string{
		"Unit.PartOf":           "cilock-agent@%i.service",
		"Unit.JoinsNamespaceOf": "cilock-agent@%i.service",
		"Socket.ListenStream":   EgressListen,
		"Socket.Accept":         "no",
		"Socket.PrivateNetwork": "yes",
		// Without these two the joined agent silently gets the host's /tmp
		// and IPC namespace (design §9, X1, systemd 252 and 255).
		"Socket.PrivateTmp": "yes",
		"Socket.PrivateIPC": "yes",
	} {
		require.Equal(t, []string{want}, d[k], k)
	}
	require.Len(t, d, 8, "nothing else")
}

func TestEgressServiceRunsOutsideTheNamespaceAsItsOwnUser(t *testing.T) {
	d := directivesOf(t, EgressServiceTemplate)
	for k, want := range map[string]string{
		"Unit.Requires":                   "cilock-egress@%i.socket",
		"Unit.PartOf":                     "cilock-agent@%i.service",
		"Service.Type":                    "exec",
		"Service.User":                    EgressUser,
		"Service.ExecStart":               ShimPath + " node egress-proxy --instance %i",
		"Service.NoNewPrivileges":         "yes",
		"Service.CapabilityBoundingSet":   "",
		"Service.RestrictAddressFamilies": "AF_UNIX AF_INET AF_INET6",
		"Service.IPAddressDeny":           "link-local multicast",
		"Service.InaccessiblePaths":       "-/var/lib/cilock-node",
	} {
		require.Equal(t, []string{want}, d[k], k)
	}
	// It must dial from the host namespace and must not join the agent's.
	require.NotContains(t, d, "Service.PrivateNetwork")
	require.NotContains(t, d, "Unit.JoinsNamespaceOf")
	require.NotContains(t, EgressServiceTemplate, "User=%")
}

func TestCheckEgressCompanions(t *testing.T) {
	sock := UnitFile{FragmentPath: EgressSocketPath, Content: []byte(EgressSocketTemplate)}
	svc := UnitFile{FragmentPath: EgressServicePath, Content: []byte(EgressServiceTemplate)}
	require.NoError(t, CheckEgressCompanions(sock, svc))

	edited := svc
	edited.Content = []byte(strings.Replace(EgressServiceTemplate, "IPAddressDeny=link-local multicast\n", "", 1))
	withDropIn := sock
	withDropIn.DropIns = []DropInFile{{Path: "/etc/systemd/system/cilock-egress@a.socket.d/x.conf", Content: []byte("[Socket]\n")}}
	moved := sock
	moved.FragmentPath = "/run/systemd/system/" + EgressSocketName
	for name, pair := range map[string][2]UnitFile{
		"swapped":    {svc, sock},
		"edited":     {sock, edited},
		"drop-in":    {withDropIn, svc},
		"moved":      {moved, svc},
		"v1 as both": {{FragmentPath: EgressSocketPath, Content: []byte(Template)}, svc},
	} {
		require.Error(t, CheckEgressCompanions(pair[0], pair[1]), name)
	}
}
