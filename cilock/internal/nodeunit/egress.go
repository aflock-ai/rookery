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

package nodeunit

import (
	"fmt"
	"strings"
)

// Egress profile v2 (docs/design/planned/alps2-egress-profile.md §2.2). The
// socket unit has PID 1 bind 127.0.0.1:3128 inside a fresh network
// namespace; the agent unit joins that namespace, so the listener is its only
// way out; the proxy service runs in the host's namespace as cilock-egress
// and holds the listening descriptor.
//
// These digests are pinned and NOT published: IsPublishedTemplate refuses
// them, so the node's gate cannot launch a v2 agent and no verifier credits
// one until B10 (design §5) checks the egress block. Publishing is the PR
// that lands B10.
const (
	EgressUser        = "cilock-egress"
	EgressSocketName  = "cilock-egress@.socket"
	EgressSocketPath  = "/etc/systemd/system/" + EgressSocketName
	EgressServiceName = "cilock-egress@.service"
	EgressServicePath = "/etc/systemd/system/" + EgressServiceName
	EgressListen      = "127.0.0.1:3128"
	EgressRunDir      = "/run/cilock-egress"
)

// EgressSocketTemplate runs no process, but it is the first unit of the
// joined set to start, so it defines the set's network, IPC and /tmp
// namespaces. Without PrivateTmp= and PrivateIPC= here, the agent that joins
// it gets the host's /tmp and IPC namespace whatever the agent unit sets
// (measured on systemd 252 and 255, design §9).
const EgressSocketTemplate = `# cilock-egress@.socket: the agent's only network exit under egress profile v2,
# installed root-owned by "cilock node install". Do not edit: the launch receipt
# hashes this file, and a verifier credits only published digests.
[Unit]
Description=cilock egress listener for agent session %i
PartOf=cilock-agent@%i.service
JoinsNamespaceOf=cilock-agent@%i.service

[Socket]
ListenStream=127.0.0.1:3128
Accept=no
PrivateNetwork=yes
PrivateTmp=yes
PrivateIPC=yes
`

// EgressServiceTemplate is the proxy. It sets no PrivateNetwork=, so it
// dials from the host's namespace while holding the descriptor PID 1 bound
// in the agent's. Type=exec: the agent, ordered after it, starts only once
// the proxy binary runs.
const EgressServiceTemplate = `# cilock-egress@.service: the per-launch CONNECT proxy under egress profile v2,
# installed root-owned by "cilock node install". Do not edit: the launch receipt
# hashes this file, and a verifier credits only published digests.
[Unit]
Description=cilock egress proxy for agent session %i
Requires=cilock-egress@%i.socket
After=cilock-egress@%i.socket
PartOf=cilock-agent@%i.service

[Service]
Type=exec
User=cilock-egress
ExecStart=/usr/libexec/cilockd/cilock node egress-proxy --instance %i
Restart=no
RuntimeDirectory=cilock-egress/%i
RuntimeDirectoryMode=0750
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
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
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
IPAddressDeny=link-local multicast
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@debug @mount @module @raw-io @reboot @swap @cpu-emulation @obsolete
SystemCallErrorNumber=EPERM
InaccessiblePaths=-/var/lib/cilockd
`

// AgentTemplateV2 is Template with the egress wiring: it requires the proxy
// (which requires the socket), joins the socket unit's namespaces by naming
// it rather than leaning on the inverse JoinsNamespaceOf= that v252 does not
// imply (design §2.1), lets the agent create the inet sockets it needs to
// reach the listener, and points it at the proxy. It is installed at
// TemplatePath in place of the v1 template.
var AgentTemplateV2 = strings.NewReplacer(
	"Description=cilock sandboxed agent session %i\n",
	"Description=cilock sandboxed agent session %i (egress profile v2)\n"+
		"Requires=cilock-egress@%i.service\n"+
		"After=cilock-egress@%i.service\n"+
		"JoinsNamespaceOf=cilock-egress@%i.socket\n",
	"RestrictAddressFamilies=AF_UNIX\n",
	"RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n"+
		"Environment=HTTPS_PROXY=http://127.0.0.1:3128 https_proxy=http://127.0.0.1:3128\n",
).Replace(Template)

// egressTemplates pins the profile-v2 digests by install path. Literal, like
// nodeevidence's published set, so editing a template cannot pin itself.
var egressTemplates = map[string]string{
	TemplatePath:      "1cfa48470fee7c8428b81f52cde3fed70f2d8f7c7468dd909fd415388d266859",
	EgressSocketPath:  "0c1b6c9c9f2db21ea03e7f97a6c03ba1a4b3aedd52bd8f6aa40a9fb2ef7a1085",
	EgressServicePath: "c092ea2a9c4d868791aa1e5f33ab2d5070aa45e0256d8da997df704f7f7c421d",
}

// UnitFile is one unit as the manager reports it: the fragment path, the
// bytes the caller read from it once, and its drop-ins.
type UnitFile struct {
	FragmentPath string
	Content      []byte
	DropIns      []DropInFile
}

// CheckEgressCompanions is the node's pre-launch gate over the two units a
// profile-v2 launch pulls in: each at its fixed path, with the pinned bytes,
// and with no drop-in at all. The only per-instance input profile v2 admits
// is the allowlist file, so a drop-in on either unit is refused whatever it
// says.
func CheckEgressCompanions(socket, service UnitFile) error {
	for _, c := range []struct {
		u    UnitFile
		path string
	}{{socket, EgressSocketPath}, {service, EgressServicePath}} {
		if c.u.FragmentPath != c.path {
			return fmt.Errorf("egress unit fragment is %q, want %q", c.u.FragmentPath, c.path)
		}
		if sha256Hex(c.u.Content) != egressTemplates[c.path] {
			return fmt.Errorf("%s is not the pinned profile-v2 unit", c.path)
		}
		if len(c.u.DropIns) != 0 {
			return fmt.Errorf("%s has %d drop-ins; profile v2 admits none", c.path, len(c.u.DropIns))
		}
	}
	return nil
}
