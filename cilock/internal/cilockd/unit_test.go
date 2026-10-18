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

package cilockd

import (
	"slices"
	"strings"
	"testing"
)

// The directive set is pinned exactly, so adding or dropping a hardening line
// is a deliberate diff against cilockd.md §11.2, never drift.
func TestSystemdUnitDirectives(t *testing.T) {
	unit, err := Render("linux")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, line := range strings.Split(unit, "\n") {
		if line != "" && !strings.HasPrefix(line, "#") {
			got = append(got, line)
		}
	}
	want := []string{
		"[Unit]",
		"Description=cilockd, the cilock signing daemon (experimental)",
		"StartLimitIntervalSec=10min", "StartLimitBurst=3",
		"[Service]",
		"Type=notify", "User=cilockd",
		"Environment=CILOCKD_LISTEN=127.0.0.1:7717", "Environment=CILOCK_EXPERIMENTAL_DAEMON=1",
		"ExecStart=/usr/libexec/cilockd/cilock daemon _serve",
		"CapabilityBoundingSet=", "NoNewPrivileges=yes",
		"ProtectSystem=strict", "ProtectHome=read-only", "PrivateTmp=yes",
		"PrivateDevices=no", "DevicePolicy=closed",
		"RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
		"LockPersonality=yes", "MemoryDenyWriteExecute=yes", "ProtectKernelTunables=yes",
		"SystemCallFilter=@system-service",
		"StateDirectory=cilockd", "StateDirectoryMode=0711",
		"RuntimeDirectory=cilockd-public", "RuntimeDirectoryMode=0755",
		"LogsDirectory=cilockd", "LogsDirectoryMode=0750",
		"UMask=0077", "Restart=on-failure",
		"[Install]", "WantedBy=multi-user.target",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("unit directives drifted from §11.2:\ngot  %q\nwant %q", got, want)
	}
	// What the design forbids on the daemon unit, by name (§2.2, §11.2).
	for _, banned := range []string{"AmbientCapabilities=", "DynamicUser=", "PrivateNetwork=", "User=root", "DeviceAllow="} {
		if slices.ContainsFunc(got, func(l string) bool { return strings.HasPrefix(l, banned) }) {
			t.Errorf("unit sets %s", banned)
		}
	}
}

func TestRenderRefusesOtherPlatforms(t *testing.T) {
	for _, p := range []string{"", "Linux", "Darwin", "macos", "windows"} {
		if _, err := Render(p); err == nil {
			t.Errorf("Render(%q) succeeded", p)
		}
	}
}
