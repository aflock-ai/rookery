// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package nodeunit

// The module-cache fill (pushgate-compute/c6h.md C6H-D16): a oneshot unit
// cilockd starts before each compute launch, running "cilock node mod-fill"
// as FillUser in a sandbox that sees nothing of cilockd's, no workspace, no
// launch directory and not the node's checkout, and can write only the
// module cache and its result directory. It has the network; the box does
// not.
const (
	FillUnitName = "pushgate-fill.service"
	FillUnitPath = "/etc/systemd/system/" + FillUnitName
	FillUser     = "pushgate-fill"
	// FillDir is cilockd's, setgid FillUser's group: the commit's tree and the
	// request, which the fill reads through its group.
	FillDir     = ComputeDir + "/fill"
	FillTreeDir = FillDir + "/tree"
	FillRequest = FillDir + "/request.json"
	// FillOutDir is FillUser's: the fill's result, which cilockd reads.
	FillOutDir = ComputeDir + "/fill-out"
)

// FillUnit is the fill's unit. ProtectSystem=strict leaves only the two
// ReadWritePaths= writable; InaccessiblePaths= hides what a commit's
// replace or go.work could point the fill's go at; ProtectHome hides /home
// and /root; PrivateTmp gives it its own /tmp for HOME and GOCACHE.
const FillUnit = `# ` + FillUnitName + `: the Pushgate compute module-cache fill, installed by
# "cilock node setup" on a compute workspace. Do not edit.
[Unit]
Description=Pushgate compute: fill the Go module cache for one grant
# cilockd starts it two or three times per launch (a clean, the fill, a
# clean), and polkit lets no one else: systemd's start-rate limit would
# refuse a burst of short steps and, through a failed clean, every launch.
StartLimitIntervalSec=0

[Service]
Type=oneshot
User=` + FillUser + `
Group=` + FillUser + `
ExecStart=` + ShimPath + ` node mod-fill
Environment=CILOCK_EXPERIMENTAL_NODE=1
UMask=0022
TimeoutStartSec=30min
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
RemoveIPC=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@debug @mount @module @raw-io @reboot @swap @cpu-emulation @obsolete
SystemCallErrorNumber=EPERM
InaccessiblePaths=-/var/lib/cilockd -/etc/cilockd -/var/lib/cilockd-setup -/var/lib/cilockd-handoff -/srv -/var/lib/cilock-agent -/run/cilock-launch -/run/cilockd -` + ComputeRepoDir + `
ReadWritePaths=` + ComputeModCacheDir + ` ` + FillOutDir + `
`
