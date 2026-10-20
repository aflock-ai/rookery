// jade:ring local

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

package cli

import (
	"context"
	"io"
	"regexp"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
)

var (
	unitEnv    = regexp.MustCompile(`(?m)^Environment=([A-Z_]+)=(.*)$`)
	unitExec   = regexp.MustCompile(`(?m)^ExecStart=(.*)$`)
	plistEnv   = regexp.MustCompile(`<key>(CILOCK[A-Z_]*)</key>\s*<string>([^<]*)</string>`)
	plistProgs = regexp.MustCompile(`(?s)<key>ProgramArguments</key>\s*<array>(.*?)</array>`)
	plistStr   = regexp.MustCompile(`<string>([^<]*)</string>`)
)

// The units run the serve role, `cilock -d`, and set only what the serve role
// admits: a unit that set a variable ServeRole refuses would start a daemon
// that exits at once, every restart, while the old `daemon _serve` spelling
// needed CILOCK_EXPERIMENTAL_DAEMON, which ServeRole refuses
// (cilock-d.md §3.1, §3.2; cilock-d-ux.md U3). Each unit's environment is
// handed to the real serve role and must reach the listener.
func TestDaemonUnitsRunTheServeRoleWithAnEnvironmentItAdmits(t *testing.T) {
	type unit struct {
		name string
		argv []string
		env  []string
	}
	var units []unit
	if m := unitExec.FindStringSubmatch(cilockd.SystemdUnit); m != nil {
		u := unit{name: "systemd", argv: strings.Fields(m[1])}
		for _, e := range unitEnv.FindAllStringSubmatch(cilockd.SystemdUnit, -1) {
			u.env = append(u.env, e[1]+"="+e[2])
		}
		units = append(units, u)
	}
	if m := plistProgs.FindStringSubmatch(cilockd.LaunchdPlist); m != nil {
		u := unit{name: "launchd"}
		for _, s := range plistStr.FindAllStringSubmatch(m[1], -1) {
			u.argv = append(u.argv, s[1])
		}
		for _, e := range plistEnv.FindAllStringSubmatch(cilockd.LaunchdPlist, -1) {
			u.env = append(u.env, e[1]+"="+e[2])
		}
		units = append(units, u)
	}
	if len(units) != 2 {
		t.Fatalf("parsed %d units, want systemd and launchd", len(units))
	}
	for _, u := range units {
		if len(u.argv) != 2 || u.argv[1] != daemonFlag {
			t.Errorf("%s runs %q, want <binary> -d", u.name, u.argv)
		}
		listened := ""
		err := serveRole(context.Background(), ServeOptions{}, serveProcess{env: u.env, euid: 1000, stderr: io.Discard,
			serve: func(_ context.Context, listen string, _ io.Writer) error { listened = listen; return nil }})
		if err != nil || listened != cilockd.ListenAddr {
			t.Errorf("%s environment %q: serve role %v, listened on %q", u.name, u.env, err, listened)
		}
	}
}
