// jade:ring local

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

import (
	"strings"
	"testing"
)

// The fill runs commit-controlled input through go with the network: its
// unit must hide cilockd's state, every workspace, the launch directories
// and the node's checkout, run as its own user with no capabilities, and
// write only the cache and its result (C6H-D16).
func TestFillUnitIsSandboxed(t *testing.T) {
	for _, want := range []string{
		"User=pushgate-fill", "NoNewPrivileges=yes", "CapabilityBoundingSet=\n", "AmbientCapabilities=\n",
		"ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes",
		"InaccessiblePaths=-/var/lib/cilockd -/etc/cilockd -/var/lib/cilockd-setup -/var/lib/cilockd-handoff -/srv -/var/lib/cilock-agent -/run/cilock-launch -/run/cilockd -/var/lib/pushgate/compute/repo\n",
		"ReadWritePaths=/var/lib/pushgate/compute/modcache /var/lib/pushgate/compute/fill-out\n",
		"ExecStart=" + ShimPath + " node mod-fill\n",
		// A call outside the filter fails with EPERM, never kills the fill:
		// cilock probes bpf(2) at start (the root harness saw SIGSYS).
		"SystemCallFilter=@system-service\n", "SystemCallErrorNumber=EPERM\n",
		// No start-rate limit: a burst of short steps starts it many times.
		"[Unit]\nDescription=Pushgate compute: fill the Go module cache for one grant\n", "StartLimitIntervalSec=0\n",
	} {
		if !strings.Contains(FillUnit, want) {
			t.Errorf("the fill unit lacks %q", want)
		}
	}
	if strings.Contains(FillUnit, "ReadWritePaths="+FillDir+"\n") || strings.Count(FillUnit, "ReadWritePaths=") != 1 {
		t.Error("the fill can write more than the cache and its result")
	}
}
