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
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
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
Environment=CILOCK_EXPERIMENTAL_NODE=1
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
	"95c2dc9f2e4917457982666ea6a0ea7813278a4fa451cf4e6b83488e6f476c22": "cilock-agent@.service v1, rev 2 (CILOCK_EXPERIMENTAL_NODE)",
}

// PublishedTemplates is the compiled set, sorted, for a verifier's policy.
func PublishedTemplates() []string {
	out := make([]string, 0, len(publishedTemplates))
	for d := range publishedTemplates {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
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

// NewProfile builds the receipt's profile object (plan Appendix B) from the
// template and drop-in bytes it is given: their digests, every drop-in
// directive as systemd reads it, and boundary_sha256 from
// nodeevidence.BoundaryDigest, the function the verifier (B4) recomputes it
// with. It does not judge the files. A drop-in it cannot
// parse the way systemd would is refused rather than recorded with a guess.
func NewProfile(user string, template []byte, dropins []DropInFile) (nodeevidence.Profile, error) {
	unit, err := UnitName(user)
	if err != nil {
		return nodeevidence.Profile{}, err
	}
	p := nodeevidence.Profile{Kind: ProfileKind, Unit: unit, TemplateSHA256: sha256Hex(template), Dropins: []nodeevidence.Dropin{}}
	for _, d := range dropins {
		if !dropInPathPattern.MatchString(d.Path) || path.Clean(d.Path) != d.Path {
			return nodeevidence.Profile{}, fmt.Errorf("drop-in path %q: want a clean ASCII absolute path", d.Path)
		}
		dirs, err := parseDirectives(d.Content)
		if err != nil {
			return nodeevidence.Profile{}, fmt.Errorf("drop-in %s: %w", d.Path, err)
		}
		p.Dropins = append(p.Dropins, nodeevidence.Dropin{Path: d.Path, SHA256: sha256Hex(d.Content), Directives: dirs})
	}
	if p.BoundarySHA256, err = nodeevidence.BoundaryDigest(p); err != nil {
		return nodeevidence.Profile{}, err
	}
	return p, nil
}

// parseDirectives reads a unit file the way systemd does for the subset it
// accepts: blank lines and lines starting with # or ; are skipped, [Section]
// opens a section, and Key=Value is split at the first "=" with surrounding
// spaces and tabs trimmed. A line continued with a backslash, a directive
// outside a section and a line that is neither are refused. So is any byte
// on which systemd's reading and this one could differ: invalid UTF-8 and
// every control character but tab and LF (systemd also ends a line at CR and
// NUL, so a directive after a bare CR would apply unseen).
func parseDirectives(content []byte) ([]nodeevidence.Directive, error) {
	if !utf8.Valid(content) {
		return nil, errors.New("not UTF-8")
	}
	if i := bytes.IndexFunc(content, isForeignControl); i >= 0 {
		return nil, fmt.Errorf("control byte %#x at offset %d", content[i], i)
	}
	dirs := []nodeevidence.Directive{}
	section := ""
	for i, line := range strings.Split(string(content), "\n") {
		d, err := parseLine(strings.Trim(line, " \t"), &section)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		if d != nil {
			dirs = append(dirs, *d)
		}
	}
	return dirs, nil
}

// isForeignControl is every control character but tab and LF.
func isForeignControl(r rune) bool { return (r < 0x20 && r != '\t' && r != '\n') || r == 0x7f }

// parseLine reads one trimmed line: nil for a blank, a comment or a section
// header (which it records in section), else the directive.
func parseLine(line string, section *string) (*nodeevidence.Directive, error) {
	switch {
	case line == "" || line[0] == '#' || line[0] == ';':
		return nil, nil
	case strings.HasSuffix(line, "\\"):
		return nil, errors.New("continuation lines are not accepted")
	case line[0] == '[':
		name, ok := strings.CutSuffix(line[1:], "]")
		if !ok || name == "" || strings.ContainsAny(name, "[]") {
			return nil, errors.New("malformed section header")
		}
		*section = name
		return nil, nil
	}
	key, value, ok := strings.Cut(line, "=")
	key = strings.Trim(key, " \t")
	if !ok || key == "" || *section == "" {
		return nil, errors.New("want Key=Value inside a section")
	}
	return &nodeevidence.Directive{Section: *section, Key: key, Value: strings.Trim(value, " \t")}, nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
