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

package launchdbox

import (
	_ "embed"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// print-system.txt is `launchctl print system` as uid 501 on macOS 27.2,
// 2026-10-24, cut to a few services and one other section.
//
//go:embed testdata/print-system.txt
var printSystem string

func TestParseServicesReadsPidAndLabel(t *testing.T) {
	got, err := ParseServices([]byte(printSystem))
	require.NoError(t, err)
	require.Equal(t, []Service{
		{PID: 0, Label: "com.apple.backgroundassets.managed.relay.service"},
		{PID: 0, Label: "com.apple.security.agent.login.00000000-0000-0000-0000-0000000186B6"},
		{PID: 662, Label: "com.apple.driverkit.AppleUserHIDDrivers-0x10000137c"},
		{PID: 0, Label: "com.apple.rpmuxd"},
		{PID: 48346, Label: "com.apple.lskdd"},
		{PID: 842, Label: "com.apple.kernelmanager_helper"},
	}, got, "only the services section counts, not attractive services")
}

func TestParseServicesRefusesWhatItCannotStandBehind(t *testing.T) {
	box := "\t\t     901      - \tcom.testifysec.cilock-agent.agent1\n"
	for name, out := range map[string]string{
		"another domain":      strings.Replace(printSystem, "system = {", "gui/501 = {", 1),
		"no services section": "system = {\n}\n",
		"two services sections": strings.Replace(printSystem, "\tattractive services = {",
			"\tservices = {\n"+box+"\t}\n\tattractive services = {", 1),
		"services never closed":      "system = {\n\tservices = {\n" + box + "}\n",
		"a pid that is not a number": strings.Replace(printSystem, "     662", "     6x2", 1),
		"a negative pid":             strings.Replace(printSystem, "     662", "    -662", 1),
		"a line with no label":       strings.Replace(printSystem, "\tcom.apple.rpmuxd", "\t", 1),
		"a label twice":              strings.Replace(printSystem, "com.apple.rpmuxd", "com.apple.lskdd", 1),
	} {
		_, err := ParseServices([]byte(out))
		require.Error(t, err, name)
	}
}
