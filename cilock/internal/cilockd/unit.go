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

package cilockd

import "fmt"

// SystemdUnit is cilockd.service as cilockd.md §11.2 writes the daemon's
// "full block". Section numbers below are cilockd.md's. Phase 1 omissions,
// both stricter than the design text: no DeviceAllow=/dev/tpmrm0 and no
// SupplementaryGroups=tss until the Phase 4 TPM work, so DevicePolicy=closed
// admits only the pseudo devices; and no cilockd-spawn units, because the
// helper does not exist yet.
const SystemdUnit = `# cilockd.service: rendered by "cilock daemon render", installed by nothing.
# EXPERIMENTAL. Design: docs/design/cilockd/cilockd.md §11.2.
[Unit]
Description=cilockd, the cilock signing daemon (experimental)
# §11.2: Restart= with a bounded start limit, so a held port is not a crash loop.
StartLimitIntervalSec=10min
StartLimitBurst=3

[Service]
# §11.2: Type=notify; the daemon reports READY=1 only after the bind succeeds.
Type=notify
# §2.2: a static system account (useradd --system), never DynamicUser=.
User=cilockd
# §11.2: the address reaches the daemon from its own unit, never the agent's environment.
Environment=CILOCKD_LISTEN=127.0.0.1:7717
# §2.2 layout table: the binary under libexec, root-owned 0755. cilock-d.md §3.1:
# the serve role is spelled cilock -d, which refuses every other CILOCK* variable.
ExecStart=/usr/libexec/cilockd/cilock -d
# §2.2: cilockd holds no capability; §11.2: CapabilityBoundingSet= (empty).
CapabilityBoundingSet=
NoNewPrivileges=yes
# §11.2: read-only system and home; the daemon writes nothing in any workspace.
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
# §11.2: PrivateDevices=no is required for the Phase 4 TPM; DevicePolicy=closed
# admits only the pseudo devices until then.
PrivateDevices=no
DevicePolicy=closed
# §11.2: AF_NETLINK for NETLINK_SOCK_DIAG; never PrivateNetwork=, which has its own loopback.
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
LockPersonality=yes
MemoryDenyWriteExecute=yes
ProtectKernelTunables=yes
SystemCallFilter=@system-service
# §2.2 layout table: state 0711 (traverse, never list), public state 0755, logs 0750.
StateDirectory=cilockd
StateDirectoryMode=0711
RuntimeDirectory=cilockd-public
RuntimeDirectoryMode=0755
LogsDirectory=cilockd
LogsDirectoryMode=0750
UMask=0077
Restart=on-failure

[Install]
WantedBy=multi-user.target
`

// Render returns the init-system artifact for platform: the systemd unit on
// linux, the LaunchDaemon plist on darwin, the install plan on windows. It
// writes nothing.
func Render(platform string) (string, error) {
	switch platform {
	case goosLinux:
		return SystemdUnit, nil
	case goosDarwin:
		return LaunchdPlist, nil
	case goosWindows:
		return renderWindowsPlan(WindowsInstallPlan()), nil
	default:
		return "", fmt.Errorf("cilock daemon render: platform %q is not supported in this phase (linux, darwin or windows)", platform)
	}
}
