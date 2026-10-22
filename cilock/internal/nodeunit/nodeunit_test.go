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
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/stretchr/testify/require"
)

// The template digest is pinned. Editing Template without updating this
// constant and the published set is a red test, on purpose: a verifier
// credits only published digests, so a template change is a publication.
const goldenTemplateSHA256 = "95c2dc9f2e4917457982666ea6a0ea7813278a4fa451cf4e6b83488e6f476c22"

func TestTemplateDigestIsPinnedAndPublished(t *testing.T) {
	require.Equal(t, goldenTemplateSHA256, TemplateSHA256())
	require.True(t, IsPublishedTemplate(TemplateSHA256()))
	require.False(t, IsPublishedTemplate(strings.Repeat("0", 64)))
}

// Every property the read-back credits (plan §5.1) and every property that
// keeps the agent away from a privileged IPC service must be present, once.
func TestTemplateCarriesTheSandbox(t *testing.T) {
	directives := map[string][]string{}
	for _, line := range strings.Split(Template, "\n") {
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		require.True(t, ok, "line %q is not a directive", line)
		directives[k] = append(directives[k], v)
	}
	for k, want := range map[string]string{
		"User":                  NoAgentUser,
		"Environment":           "CILOCK_EXPERIMENTAL_NODE=1",
		"NoNewPrivileges":       "yes",
		"CapabilityBoundingSet": "",
		"AmbientCapabilities":   "",
		"PrivateNetwork":        "yes",
		"PrivateTmp":            "yes",
		"PrivateDevices":        "yes",
		"PrivateIPC":            "yes",
		"ProtectHome":           "yes",
		"ProtectSystem":         "strict",
		"ProtectProc":           "invisible",
		"RestrictNamespaces":    "yes",
		"RestrictSUIDSGID":      "yes",
		"TemporaryFileSystem":   "/run:ro",
		"BindReadOnlyPaths":     LaunchDir + "/%i",
		"ExecStart":             ShimPath + " node shim --instance %i",
		"Restart":               "no",
	} {
		require.Equal(t, []string{want}, directives[k], "directive %s", k)
	}
	// The uid never comes from the instance name (plan §5.2 item 2), and the
	// unescaped %I specifier never appears.
	require.NotContains(t, Template, "User=%")
	require.NotContains(t, Template, "%I")
	require.NotContains(t, directives, "Group")
	require.NotContains(t, directives, "DynamicUser")
}

func TestRenderDropInGolden(t *testing.T) {
	got, err := RenderDropIn(AgentSpec{User: "agent1", Workspace: "/srv/agents/agent1"})
	require.NoError(t, err)
	require.Equal(t, "# Written by \"cilock node enable-agent\". The launch receipt hashes this file.\n"+
		"[Service]\n"+
		"User=agent1\n"+
		"WorkingDirectory=/srv/agents/agent1\n"+
		"ReadWritePaths=/srv/agents/agent1\n", got)
	path, _ := DropInPath("agent1")
	require.Equal(t, "/etc/systemd/system/cilock-agent@agent1.service.d/10-agent.conf", path)
	unit, _ := UnitName("agent1")
	require.Equal(t, "cilock-agent@agent1.service", unit)
}

func TestAgentSpecRefusesEveryNameOutsideThePolkitPattern(t *testing.T) {
	ws := "/srv/agents/a"
	for _, user := range []string{
		"", "root", NodeUser, NoAgentUser, "nobody", "A", "Agent", "1agent", "-agent",
		"a b", "a\nb", "a.b", "a@b", "a/b", "../a", "%i", "a%n", "a:b", "a\\x2d",
		strings.Repeat("a", 33), "ä", "a\x00",
	} {
		_, err := RenderDropIn(AgentSpec{User: user, Workspace: ws})
		require.Error(t, err, "user %q", user)
		_, err = UnitName(user)
		require.Error(t, err, "unit for %q", user)
	}
	for _, user := range []string{"a", "_a", "agent1", "agent_1", "agent-1", strings.Repeat("a", 32)} {
		_, err := RenderDropIn(AgentSpec{User: user, Workspace: ws})
		require.NoError(t, err, "user %q", user)
	}
}

func TestAgentSpecRefusesEveryWorkspaceOutsideTheAllowedRoots(t *testing.T) {
	for _, ws := range []string{
		"", "srv/a", "/srv", "/srv/", "/srv/a/", "/srv//a", "/srv/./a", "/srv/a/..",
		"/srv/../etc", "/srv/a/../../etc", "/srv/a b", "/srv/a\nExecStartPre=/bin/sh",
		"/srv/%h", "/srv/a;b", "/srv/a\"b", "/srv/a\\b", "/srv/ä", "/home/agent", "/root/x",
		"/tmp/x", "/run/x", "/etc/x", "/var/lib/cilock-node/x", "/var/lib/cilock-agent",
		"/var/lib/cilock-agentx/y", "/srvx/a", "/var/lib/x", "/srv/" + strings.Repeat("a", 250),
		"/srv/-a",
	} {
		_, err := RenderDropIn(AgentSpec{User: "agent1", Workspace: ws})
		require.Error(t, err, "workspace %q", ws)
	}
	for _, ws := range []string{"/srv/a", "/srv/agents/agent1/ws", "/var/lib/cilock-agent/a1", "/srv/a.b/c_d-e"} {
		_, err := RenderDropIn(AgentSpec{User: "agent1", Workspace: ws})
		require.NoError(t, err, "workspace %q", ws)
	}
}

// The profile NewProfile builds for the rendered drop-in. boundary_sha256 is
// nodeevidence.BoundaryDigest of it, the one function the verifier (B4) also
// calls; the pinned value catches a change to either side.
func TestNewProfileGolden(t *testing.T) {
	p := fixtureProfile(t)
	dropin := renderFixture(t, "agent1", "/srv/a")
	require.Equal(t, nodeevidence.Profile{
		Kind:           ProfileKind,
		Unit:           "cilock-agent@agent1.service",
		TemplateSHA256: TemplateSHA256(),
		Dropins: []nodeevidence.Dropin{{
			Path:   "/etc/systemd/system/cilock-agent@agent1.service.d/10-agent.conf",
			SHA256: hexOf(string(dropin)),
			Directives: []nodeevidence.Directive{
				{Section: "Service", Key: "User", Value: "agent1"},
				{Section: "Service", Key: "WorkingDirectory", Value: "/srv/a"},
				{Section: "Service", Key: "ReadWritePaths", Value: "/srv/a"},
			},
		}},
		BoundarySHA256: p.BoundarySHA256,
	}, p)
	again, err := nodeevidence.BoundaryDigest(p)
	require.NoError(t, err)
	require.Equal(t, again, p.BoundarySHA256)
	require.Equal(t, "c88a1994fd59b8eb98195973a3f2cbe9d1b2b2eae30424355e6fee9869254142", p.BoundarySHA256)
}

// The profile a node builds from the drop-in enable-agent renders passes the
// verifier's B4 under its default policy, refused only because the workspace
// bind waits for B4m (#14088: the two lists were different and nothing held
// them equal). Every workspace the node accepts passes B4's own rule.
func TestRenderedDropInPassesTheVerifiersB4(t *testing.T) {
	policy := nodeevidence.Policy{PublishedTemplates: PublishedTemplates(), AllowedDropinKeys: nodeevidence.DefaultAllowedDropinKeys}
	for _, ws := range []string{"/srv/a", "/srv/agents/agent1/ws", "/var/lib/cilock-agent/a1", "/srv/a.b/c_d-e"} {
		path, _ := DropInPath("agent1")
		p, err := NewProfile("agent1", []byte(Template), []DropInFile{{Path: path, Content: renderFixture(t, "agent1", ws)}})
		require.NoError(t, err)
		got := nodeevidence.ProfileFailures(p, policy)
		require.Len(t, got, 1, "workspace %s: %+v", ws, got)
		require.Equal(t, nodeevidence.CheckMounts, got[0].Check, "workspace %s: %+v", ws, got)
	}
}

// The digest moves when the user, any byte of any file, a path, or the order
// of the drop-ins moves.
func TestNewProfileDigestCoversEveryInput(t *testing.T) {
	base := fixtureProfile(t)
	path, _ := DropInPath("agent1")
	dropin := renderFixture(t, "agent1", "/srv/a")
	other := DropInFile{Path: "/etc/systemd/system/service.d/zz.conf", Content: []byte("[Service]\nUser=root\n")}
	for name, in := range map[string]struct {
		user, template string
		files          []DropInFile
	}{
		"user":         {"agent2", Template, []DropInFile{{Path: path, Content: dropin}}},
		"template":     {"agent1", Template + "#\n", []DropInFile{{Path: path, Content: dropin}}},
		"dropin bytes": {"agent1", Template, []DropInFile{{Path: path, Content: renderFixture(t, "agent1", "/srv/b")}}},
		"dropin path":  {"agent1", Template, []DropInFile{{Path: path + "x", Content: dropin}}},
		"no dropins":   {"agent1", Template, nil},
		"two dropins":  {"agent1", Template, []DropInFile{{Path: path, Content: dropin}, other}},
		"swapped pair": {"agent1", Template, []DropInFile{other, {Path: path, Content: dropin}}},
	} {
		p, err := NewProfile(in.user, []byte(in.template), in.files)
		require.NoError(t, err, name)
		require.NotNil(t, p.Dropins, name)
		require.NotEqual(t, base.BoundarySHA256, p.BoundarySHA256, name)
	}
}

// A drop-in the node cannot read the way systemd does is refused rather than
// recorded with a guess: the verifier reads Directives to decide the drop-in
// names only the agent's user and workspace.
func TestNewProfileRefusesWhatItCannotParse(t *testing.T) {
	path, _ := DropInPath("agent1")
	for name, content := range map[string]string{
		"no section":    "User=agent1\n",
		"continuation":  "[Service]\nExecStartPre=/bin/true \\\n  /bin/sh\n",
		"no equals":     "[Service]\nUser\n",
		"empty key":     "[Service]\n=agent1\n",
		"bad section":   "[Service\nUser=agent1\n",
		"empty section": "[]\nUser=agent1\n",
		"nul":           "[Service]\nUser=agent\x001\n",
		"invalid utf-8": "[Service]\nUser=\xff\n",
		// systemd ends a line at a bare CR: the comment would hide User=root.
		"cr in comment": "[Service]\nUser=agent1\n# c\rUser=root\n",
		"crlf":          "[Service]\r\nUser=agent1\r\n",
		"vertical tab":  "[Service]\n\vUser=root\n",
		"form feed":     "[Service]\nUser=agent1\f\n",
		"escape":        "[Service]\nUser=agent1\x1b\n",
		"delete":        "[Service]\nUser=agent1\x7f\n",
	} {
		_, err := NewProfile("agent1", []byte(Template), []DropInFile{{Path: path, Content: []byte(content)}})
		require.Error(t, err, name)
	}
	for name, p := range map[string]string{
		"relative": "etc/x.conf", "unclean": "/etc/systemd/../x.conf",
		"space": "/etc/systemd/system/a b.conf", "nonascii": "/etc/systemd/system/ä.conf",
	} {
		_, err := NewProfile("agent1", []byte(Template), []DropInFile{{Path: p, Content: []byte("[Service]\n")}})
		require.Error(t, err, name)
	}
	_, err := NewProfile("root", []byte(Template), nil)
	require.Error(t, err)
}

// Comments, blank lines and whitespace around "=" are what systemd ignores;
// the directives are recorded as systemd reads them, in file order.
func TestNewProfileParsesDirectivesAsSystemdReadsThem(t *testing.T) {
	path, _ := DropInPath("agent1")
	p, err := NewProfile("agent1", []byte(Template), []DropInFile{{Path: path, Content: []byte(
		"# c\n; c\n\n[Unit]\n \t Description = x y \t\n[Service]\nUser=agent1\nEnvironment=A=B\nUser=\n")}})
	require.NoError(t, err)
	require.Equal(t, []nodeevidence.Directive{
		{Section: "Unit", Key: "Description", Value: "x y"},
		{Section: "Service", Key: "User", Value: "agent1"},
		{Section: "Service", Key: "Environment", Value: "A=B"},
		{Section: "Service", Key: "User", Value: ""},
	}, p.Dropins[0].Directives)
}

func renderFixture(t *testing.T, user, ws string) []byte {
	t.Helper()
	d, err := RenderDropIn(AgentSpec{User: user, Workspace: ws})
	require.NoError(t, err)
	return []byte(d)
}

func fixtureProfile(t *testing.T) nodeevidence.Profile {
	t.Helper()
	path, _ := DropInPath("agent1")
	p, err := NewProfile("agent1", []byte(Template), []DropInFile{{Path: path, Content: renderFixture(t, "agent1", "/srv/a")}})
	require.NoError(t, err)
	return p
}

func hexOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
