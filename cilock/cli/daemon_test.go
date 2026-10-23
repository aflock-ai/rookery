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

package cli

import (
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
)

// Without the gate the default surface is unchanged: no command, no help line.
func TestDaemonCommandAbsentWithoutExperimentalGate(t *testing.T) {
	for _, v := range []string{"", "0", "true", "yes"} {
		t.Setenv(experimentalDaemonEnv, v)
		for _, c := range New().Commands() {
			if c.Name() == "daemon" {
				t.Fatalf("%s=%q registered the daemon command", experimentalDaemonEnv, v)
			}
		}
		if err := executeCmd("daemon", "render"); err == nil {
			t.Fatalf("%s=%q: `cilock daemon render` ran", experimentalDaemonEnv, v)
		}
	}
}

func TestDaemonRenderAndServeBehindGate(t *testing.T) {
	t.Setenv(experimentalDaemonEnv, "1")
	stdout, _, err := executeCmdOutput("daemon", "render", "--platform", "linux")
	if err != nil || stdout != cilockd.SystemdUnit {
		t.Fatalf("render: %v\n%s", err, stdout)
	}
	if stdout, _, err := executeCmdOutput("daemon", "render", "--platform", "darwin"); err != nil || stdout != cilockd.LaunchdPlist {
		t.Fatalf("render --platform darwin: %v\n%s", err, stdout)
	}
	want, _ := cilockd.Render("windows")
	if stdout, _, err := executeCmdOutput("daemon", "render", "--platform", "windows"); err != nil || stdout != want || !strings.Contains(stdout, `NT SERVICE\cilockd`) {
		t.Fatalf("render --platform windows: %v\n%s", err, stdout)
	}
	if _, _, err := executeCmdOutput("daemon", "render", "--platform", "freebsd"); err == nil {
		t.Fatal("render --platform freebsd succeeded")
	}
	help, _, _ := executeCmdOutput("--help")
	if strings.Contains(help, "daemon") {
		t.Fatal("the experimental daemon group shows in root help")
	}
	_, _, err = executeCmdOutput("daemon", "_serve", "--listen", "0.0.0.0:7717")
	if err == nil || !strings.Contains(err.Error(), cilockd.CodeListenNotLoopback) {
		t.Fatalf("_serve --listen 0.0.0.0:7717 = %v, want %s", err, cilockd.CodeListenNotLoopback)
	}
	t.Setenv("CILOCKD_LISTEN", "[::]:7717")
	if _, _, err = executeCmdOutput("daemon", "_serve"); err == nil || !strings.Contains(err.Error(), cilockd.CodeListenNotLoopback) {
		t.Fatalf("_serve with CILOCKD_LISTEN=[::]:7717 = %v, want %s", err, cilockd.CodeListenNotLoopback)
	}
}
