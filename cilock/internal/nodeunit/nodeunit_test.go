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

	"github.com/stretchr/testify/require"
)

// The template digest is pinned. Editing Template without updating this
// constant and the published set is a red test, on purpose: a verifier
// credits only published digests, so a template change is a publication.
const goldenTemplateSHA256 = "7213e5eeb1b3c984cc9737c98d8deacb9da4acc9b753a9d71c4b8e3c889ead3c"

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

// Golden: the canonical JSON and its digest for one fixed profile. F1
// recomputes boundary_sha256 in another module; this vector is the contract.
func TestBoundaryDigestGolden(t *testing.T) {
	p := fixtureProfile()
	canonical, err := p.canonical()
	require.NoError(t, err)
	require.Equal(t, `{"dropins":[{"path":"/etc/systemd/system/cilock-agent@agent1.service.d/10-agent.conf","sha256":"`+
		hexOf("dropin")+`"}],"kind":"systemd-unit","template_sha256":"`+hexOf("template")+
		`","unit":"cilock-agent@agent1.service"}`, string(canonical))
	sum := sha256.Sum256(canonical)
	got, err := p.ComputeBoundary()
	require.NoError(t, err)
	require.Equal(t, hex.EncodeToString(sum[:]), got)
	require.Equal(t, "c99d94b4a813c59c24862e8bd572624b13ef4a2209aa70520b4fbb0032a0c0cd", got)
}

// The digest excludes itself and moves when any other field moves.
func TestBoundaryDigestCoversEveryField(t *testing.T) {
	base := fixtureProfile()
	want, err := base.ComputeBoundary()
	require.NoError(t, err)

	withSelf := fixtureProfile()
	withSelf.BoundarySHA256 = strings.Repeat("f", 64)
	got, err := withSelf.ComputeBoundary()
	require.NoError(t, err)
	require.Equal(t, want, got)

	two := []DropIn{{Path: "/etc/systemd/system/cilock-agent@agent1.service.d/10-agent.conf", SHA256: hexOf("a")},
		{Path: "/etc/systemd/system/service.d/zz.conf", SHA256: hexOf("b")}}
	for name, mutate := range map[string]func(*Profile){
		"unit":         func(p *Profile) { p.Unit = "cilock-agent@agent2.service" },
		"template":     func(p *Profile) { p.TemplateSHA256 = hexOf("other") },
		"dropin path":  func(p *Profile) { p.DropIns[0].Path = "/etc/systemd/system/cilock-agent@.service.d/10-agent.conf" },
		"dropin hash":  func(p *Profile) { p.DropIns[0].SHA256 = hexOf("other") },
		"no dropins":   func(p *Profile) { p.DropIns = []DropIn{} },
		"two dropins":  func(p *Profile) { p.DropIns = append([]DropIn(nil), two...) },
		"swapped pair": func(p *Profile) { p.DropIns = []DropIn{two[1], two[0]} },
	} {
		p := fixtureProfile()
		mutate(&p)
		got, err := p.ComputeBoundary()
		require.NoError(t, err, name)
		require.NotEqual(t, want, got, name)
	}
}

func TestProfileRefusesMalformedFields(t *testing.T) {
	for name, mutate := range map[string]func(*Profile){
		"kind":            func(p *Profile) { p.Kind = "transient" },
		"unit":            func(p *Profile) { p.Unit = "cilock-agent@root.service" },
		"unit suffix":     func(p *Profile) { p.Unit = "cilock-agent@agent1.socket" },
		"template upper":  func(p *Profile) { p.TemplateSHA256 = strings.ToUpper(hexOf("template")) },
		"template short":  func(p *Profile) { p.TemplateSHA256 = "abc" },
		"dropin relative": func(p *Profile) { p.DropIns[0].Path = "etc/x.conf" },
		"dropin unclean":  func(p *Profile) { p.DropIns[0].Path = "/etc/systemd/../x.conf" },
		"dropin space":    func(p *Profile) { p.DropIns[0].Path = "/etc/systemd/system/a b.conf" },
		"dropin nonascii": func(p *Profile) { p.DropIns[0].Path = "/etc/systemd/system/ä.conf" },
		"dropin hash":     func(p *Profile) { p.DropIns[0].SHA256 = "" },
		"dropins nil":     func(p *Profile) { p.DropIns = nil },
	} {
		p := fixtureProfile()
		mutate(&p)
		_, err := p.ComputeBoundary()
		require.Error(t, err, name)
	}
}

func TestNewProfileHashesTheBytesItWasGiven(t *testing.T) {
	dropin, err := RenderDropIn(AgentSpec{User: "agent1", Workspace: "/srv/a"})
	require.NoError(t, err)
	path, _ := DropInPath("agent1")
	p, err := NewProfile("agent1", []byte(Template), []DropInFile{{Path: path, Content: []byte(dropin)}})
	require.NoError(t, err)
	require.Equal(t, "cilock-agent@agent1.service", p.Unit)
	require.Equal(t, TemplateSHA256(), p.TemplateSHA256)
	require.Equal(t, hexOf(dropin), p.DropIns[0].SHA256)
	again, err := p.ComputeBoundary()
	require.NoError(t, err)
	require.Equal(t, again, p.BoundarySHA256)
}

func fixtureProfile() Profile {
	return Profile{
		Kind:           ProfileKind,
		Unit:           "cilock-agent@agent1.service",
		TemplateSHA256: hexOf("template"),
		DropIns:        []DropIn{{Path: "/etc/systemd/system/cilock-agent@agent1.service.d/10-agent.conf", SHA256: hexOf("dropin")}},
	}
}

func hexOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
