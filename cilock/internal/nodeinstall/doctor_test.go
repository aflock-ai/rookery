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

//go:build linux

// jade:ring local

package nodeinstall

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
	"github.com/stretchr/testify/require"
)

// The transient probe passes only on polkit refusing StartTransientUnit. Success means the node
// can run anything as root; any other failure (no such user, a refused bus connection) proves
// nothing about polkit and fails too.
func TestDoctorFailsUnlessPolkitRefusesTheNodeATransientUnit(t *testing.T) {
	f := newFake(t)
	require.NoError(t, Install(f.Host))
	f.output["systemctl"] = "systemd 255 (255.4-1ubuntu8.18)\n+PAM\n"
	f.output["pkaction"] = "pkaction version 124\n"
	f.output["runuser"] = "Failed to start transient service unit: Interactive authentication required.\n"
	f.failed["runuser"] = true
	for _, name := range []string{"transient-unit-refused", "systemd", "polkit", "template", "polkit-rule"} {
		require.Equal(t, "pass", status(Doctor(f.Host), name), name)
	}
	require.Contains(t, f.calls, "runuser -u cilock-node -- systemd-run --no-ask-password --quiet --wait --collect -p User=root /bin/true")

	f.failed["runuser"] = false
	require.Equal(t, "fail", status(Doctor(f.Host), "transient-unit-refused"))
	f.failed["runuser"] = true
	for out, want := range map[string]string{
		"runuser: user cilock-node does not exist\n":                                                    "fail",
		"Failed to connect to system scope bus via local transport: Access denied\n":                    "fail",
		"Failed to start transient service unit: Access denied\n":                                       "warn",
		"Access denied: Failed to start transient service unit: Interactive authentication required.\n": "fail",
	} {
		f.output["runuser"] = out
		require.Equal(t, want, status(Doctor(f.Host), "transient-unit-refused"), out)
	}
	f.Euid = 1000
	require.Equal(t, "skip", status(Doctor(f.Host), "transient-unit-refused"))
}

func TestDoctorFailsOldVersionsAndEditedFiles(t *testing.T) {
	f := newFake(t)
	require.NoError(t, Install(f.Host))
	f.output["systemctl"] = "systemd 249 (249.11)\n"
	f.output["pkaction"] = "pkaction version 0.105\n"
	require.Equal(t, "fail", status(Doctor(f.Host), "systemd"))
	require.Equal(t, "fail", status(Doctor(f.Host), "polkit"))
	require.NoError(t, os.WriteFile(filepath.Join(f.Root, nodeunit.TemplatePath), []byte(nodeunit.Template+"\n"), 0o644))
	require.Equal(t, "fail", status(Doctor(f.Host), "template"))
	require.NoError(t, os.Remove(filepath.Join(f.Root, PolkitRulePath)))
	require.Equal(t, "fail", status(Doctor(f.Host), "polkit-rule"))
	require.Equal(t, "warn", status(Doctor(f.Host), "tpm"))
}

func status(checks []Check, name string) string {
	for _, c := range checks {
		if c.Name == name {
			return c.Status
		}
	}
	return "missing"
}
