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

// Package nodeunit is the one source of the ALPS 2 Linux launch boundary:
// the root-owned template unit cilock-agent@.service, the per-agent drop-in
// that names the agent's uid and workspace, and boundary_sha256, the digest a
// launch receipt carries over both. Design: docs/design/planned/alps2-linux-v5.md
// §5.2 (the unit and why it is a template, never a transient unit) and
// Appendix B (the receipt's profile object).
// It writes nothing to the host: install (C2) writes the files, the node
// (C3) hashes what the manager reports back with NewProfile.
package nodeunit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/aflock-ai/rookery/cilock/internal/canonicaljson"
)

const (
	TemplateName = "cilock-agent@.service"
	TemplatePath = "/etc/systemd/system/" + TemplateName
	// ShimPath is the root-owned cilock binary the unit runs, as the agent uid.
	ShimPath = "/usr/libexec/cilock-node/cilock"
	// NoAgentUser is the template's User=: an instance without its drop-in
	// runs as this no-login account, which owns nothing.
	NoAgentUser = "cilock-noagent"
	NodeUser    = "cilock-node"
	LaunchDir   = "/run/cilock-launch"
	ProfileKind = "systemd-unit"
	dropInName  = "10-agent.conf"
	dropInHead  = "# Written by \"cilock node enable-agent\". The launch receipt hashes this file.\n[Service]\n"
)

// Template is cilock-agent@.service. Every line is a property the receipt's
// digest covers; plan §5.1 says which of them the kernel read-back credits
// (NoNewPrivileges, the empty capability sets, the network namespace, the
// mounts) and which are defence in depth only (the syscall and address
// family filters). User= is never %i: polkit cannot see the uid, so the uid
// comes from the root-owned drop-in (§5.2 item 2). /run is replaced by an
// empty read-only tmpfs so no bus, systemd, docker or snapd socket is
// reachable by path; abstract sockets stay behind PrivateNetwork=.
const Template = `# cilock-agent@.service: the ALPS 2 launch boundary, installed root-owned by
# "cilock node install". Do not edit: the launch receipt hashes this file and
# every drop-in, and a verifier credits only published template digests.
[Unit]
Description=cilock sandboxed agent session %i

[Service]
Type=exec
User=cilock-noagent
ExecStart=/usr/libexec/cilock-node/cilock node shim --instance %i
Restart=no
KillMode=control-group
TimeoutStopSec=10s
StandardInput=null
StandardOutput=journal
StandardError=journal
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateNetwork=yes
PrivateIPC=yes
ProtectProc=invisible
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
RemoveIPC=yes
KeyringMode=private
RestrictAddressFamilies=AF_UNIX
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@debug @mount @module @raw-io @reboot @swap @cpu-emulation @obsolete
SystemCallErrorNumber=EPERM
TemporaryFileSystem=/run:ro
BindReadOnlyPaths=/run/cilock-launch/%i
InaccessiblePaths=-/var/lib/cilock-node -/etc/cilock-node
`

// publishedTemplates is the set a verifier credits (plan D7: compiled in).
// A literal, not computed from Template, so editing the template cannot
// publish itself: TestTemplateDigestIsPinnedAndPublished goes red first.
var publishedTemplates = map[string]string{
	"7213e5eeb1b3c984cc9737c98d8deacb9da4acc9b753a9d71c4b8e3c889ead3c": "cilock-agent@.service v1",
}

// TemplateSHA256 is the lowercase hex SHA-256 of Template's bytes.
func TemplateSHA256() string { return sha256Hex([]byte(Template)) }

// IsPublishedTemplate reports whether digest names a published template.
func IsPublishedTemplate(digest string) bool {
	_, ok := publishedTemplates[digest]
	return ok
}

// The agent name is the instance name: it matches the polkit rule's instance
// pattern (plan §5.2). A workspace sits under workspaceRoots, and its charset
// excludes all a unit file interprets (whitespace, quotes, \, %, ;).
var (
	userPattern       = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	reservedUsers     = map[string]bool{"root": true, "nobody": true, NodeUser: true, NoAgentUser: true}
	workspaceRoots    = []string{"/srv/", "/var/lib/cilock-agent/"}
	workspacePattern  = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)
	dropInPathPattern = regexp.MustCompile(`^/[A-Za-z0-9@._/-]+$`)
	hexPattern        = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// AgentSpec is everything an operator chooses per agent; the drop-in is a
// pure function of it.
type AgentSpec struct{ User, Workspace string }

func validUser(user string) error {
	if !userPattern.MatchString(user) || reservedUsers[user] {
		return fmt.Errorf("agent user %q: want a dedicated account name matching %s, not a reserved one", user, userPattern)
	}
	return nil
}

func (s AgentSpec) validate() error {
	if err := validUser(s.User); err != nil {
		return err
	}
	ws := s.Workspace
	if len(ws) > 200 || !workspacePattern.MatchString(ws) || path.Clean(ws) != ws {
		return fmt.Errorf("workspace %q: want a clean absolute path of [A-Za-z0-9._/-]", ws)
	}
	for _, elem := range strings.Split(ws[1:], "/") {
		if strings.HasPrefix(elem, "-") || strings.HasPrefix(elem, ".") {
			return fmt.Errorf("workspace %q: no element may start with a dash or a dot", ws)
		}
	}
	for _, root := range workspaceRoots {
		if strings.HasPrefix(ws, root) && len(ws) > len(root) {
			return nil
		}
	}
	return fmt.Errorf("workspace %q: must sit below one of %v", ws, workspaceRoots)
}

// UnitName returns cilock-agent@<user>.service.
func UnitName(user string) (string, error) {
	if err := validUser(user); err != nil {
		return "", err
	}
	return "cilock-agent@" + user + ".service", nil
}

// DropInPath returns the one drop-in path the node accepts for user.
func DropInPath(user string) (string, error) {
	unit, err := UnitName(user)
	if err != nil {
		return "", err
	}
	return "/etc/systemd/system/" + unit + ".d/" + dropInName, nil
}

// RenderDropIn returns the drop-in bytes for spec. ReadWritePaths= is the
// workspace and nothing else; ProtectSystem=strict keeps the rest read-only.
func RenderDropIn(spec AgentSpec) (string, error) {
	if err := spec.validate(); err != nil {
		return "", err
	}
	return dropInHead +
		"User=" + spec.User + "\n" +
		"WorkingDirectory=" + spec.Workspace + "\n" +
		"ReadWritePaths=" + spec.Workspace + "\n", nil
}

// DropInFile is one file the manager reports in DropInPaths, with the bytes
// the caller read from it. The caller hashes what it read, once.
type DropInFile struct {
	Path    string
	Content []byte
}

// DropIn is one drop-in as the receipt records it.
type DropIn struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// Profile is the receipt's profile object (plan Appendix B).
// BoundarySHA256 is the RFC 8785 digest of the object without itself.
type Profile struct {
	Kind           string   `json:"kind"`
	Unit           string   `json:"unit"`
	TemplateSHA256 string   `json:"template_sha256"`
	DropIns        []DropIn `json:"dropins"`
	BoundarySHA256 string   `json:"boundary_sha256,omitempty"`
}

// NewProfile hashes the template and drop-in bytes it is given and sets
// BoundarySHA256. It does not judge them.
func NewProfile(user string, template []byte, dropins []DropInFile) (Profile, error) {
	unit, err := UnitName(user)
	if err != nil {
		return Profile{}, err
	}
	p := Profile{Kind: ProfileKind, Unit: unit, TemplateSHA256: sha256Hex(template), DropIns: []DropIn{}}
	for _, d := range dropins {
		p.DropIns = append(p.DropIns, DropIn{Path: d.Path, SHA256: sha256Hex(d.Content)})
	}
	if p.BoundarySHA256, err = p.ComputeBoundary(); err != nil {
		return Profile{}, err
	}
	return p, nil
}

// ComputeBoundary returns boundary_sha256 for p, ignoring p.BoundarySHA256.
// Every string is restricted to ASCII, so the canonical form's key order and
// escaping are the same under RFC 8785 and the canonicaljson package.
func (p Profile) ComputeBoundary() (string, error) {
	canonical, err := p.canonical()
	if err != nil {
		return "", err
	}
	return sha256Hex(canonical), nil
}

func (p Profile) canonical() ([]byte, error) {
	if p.Kind != ProfileKind || !hexPattern.MatchString(p.TemplateSHA256) || p.DropIns == nil {
		return nil, errors.New("profile: want kind systemd-unit, 64 lowercase hex template_sha256 and a dropins list")
	}
	user, ok := strings.CutPrefix(p.Unit, "cilock-agent@")
	user, okSuffix := strings.CutSuffix(user, ".service")
	if !ok || !okSuffix || validUser(user) != nil {
		return nil, fmt.Errorf("profile unit %q is not a cilock-agent instance", p.Unit)
	}
	for _, d := range p.DropIns {
		if !dropInPathPattern.MatchString(d.Path) || path.Clean(d.Path) != d.Path || !hexPattern.MatchString(d.SHA256) {
			return nil, fmt.Errorf("profile drop-in %q: want a clean ASCII absolute path and 64 lowercase hex", d.Path)
		}
	}
	p.BoundarySHA256 = ""
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	return canonicaljson.Canonical(raw)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
