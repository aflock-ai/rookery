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
	"strings"
	"testing"
)

// The node serves as cilockd, from the root-owned installed binary, for the
// platform and state directory setup used, and keeps /run/cilockd (which
// the node's sockets live in) across a stop.
func TestServeUnitRunsServeAsTheNodeAccount(t *testing.T) {
	unit, err := ServeUnit("https://platform.example.com", "/var/lib/cilockd/node")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"\nUser=" + NodeUser + "\n",
		"\nExecStart=" + ShimPath + " node serve --platform-url https://platform.example.com --state-dir /var/lib/cilockd/node\n",
		"\nEnvironment=CILOCK_EXPERIMENTAL_NODE=1\n",
		"\nNoNewPrivileges=yes\n",
		"\nRuntimeDirectory=cilockd\n",
		"\nRuntimeDirectoryPreserve=yes\n",
		"\nWantedBy=multi-user.target\n",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("%s lacks %q:\n%s", ServeUnitName, want, unit)
		}
	}
	for _, line := range strings.Split(unit, "\n") {
		if strings.HasPrefix(line, "User=") && line != "User="+NodeUser {
			t.Errorf("the node serves as %q", line)
		}
		// The TPM group comes from the account's membership, which install
		// reads off the device; the unit never names a group (#15156).
		for _, p := range []string{"Group=", "SupplementaryGroups=", "AmbientCapabilities=", "CapabilityBoundingSet=CAP"} {
			if strings.HasPrefix(line, p) {
				t.Errorf("the node gets more than its account: %q", line)
			}
		}
	}
	if ServeUnitPath != "/etc/systemd/system/cilockd-node.service" {
		t.Errorf("the interim unit is %s", ServeUnitPath)
	}
}

// Only a plain https URL and a clean absolute path reach ExecStart: nothing
// systemd would split, expand or read as a specifier.
func TestServeUnitRefusesWhatSystemdWouldReinterpret(t *testing.T) {
	for _, u := range []string{
		"http://platform.example.com",
		"https://platform.example.com --state-dir /tmp",
		"https://platform.example.com\nUser=root",
		"https://platform.example.com/%h",
		"https://platform.example.com/$HOME",
		`https://platform.example.com/"x"`,
		`https://platform.example.com/a\b`,
		"https://user@platform.example.com",
		"https://platform.example.com?x=1",
		"https://platform.example.com#x",
		"https://",
		"",
	} {
		if _, err := ServeUnit(u, "/var/lib/cilockd/node"); err == nil {
			t.Errorf("ServeUnit accepted platform URL %q", u)
		}
	}
	for _, dir := range []string{"var/lib/cilockd/node", "/var/lib/../etc", "/var/lib/cilockd node", "/var/lib/%i", "/var/lib/cilockd/node/", "/var/lib/$x", ""} {
		if _, err := ServeUnit("https://platform.example.com", dir); err == nil {
			t.Errorf("ServeUnit accepted state directory %q", dir)
		}
	}
	if _, err := ServeUnit("https://platform.example.com:8443/judge", "/var/lib/cilockd/node"); err != nil {
		t.Errorf("a port and a path are plain https: %v", err)
	}
}

// A compute workspace's unit is the same unit with --compute and nothing
// else, and it refuses what ServeUnit refuses.
func TestComputeServeUnitAddsOnlyCompute(t *testing.T) {
	plain, err := ServeUnit("https://platform.example.com", "/var/lib/cilockd/node")
	if err != nil {
		t.Fatal(err)
	}
	compute, err := ComputeServeUnit("https://platform.example.com", "/var/lib/cilockd/node", "agent1")
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(plain, "--state-dir /var/lib/cilockd/node\n", "--state-dir /var/lib/cilockd/node --compute --compute-agent agent1\n", 1)
	if compute != want || compute == plain {
		t.Fatalf("compute unit:\n%s\nwant:\n%s", compute, want)
	}
	if _, err := ComputeServeUnit("http://platform.example.com", "/var/lib/cilockd/node", "agent1"); err == nil {
		t.Error("a plain-http platform was accepted")
	}
	for _, agent := range []string{"", "root", NodeUser, "a b", "agent1 --other"} {
		if _, err := ComputeServeUnit("https://platform.example.com", "/var/lib/cilockd/node", agent); err == nil {
			t.Errorf("agent %q was accepted", agent)
		}
	}
}
