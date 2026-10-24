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

// print-running.txt is `launchctl print system/com.apple.mDNSResponder.reloaded`
// as uid 501 on macOS 27.2, 2026-10-23: a non-root caller reads a system job.
//
//go:embed testdata/print-running.txt
var printRunning string

const mdnsLabel = "com.apple.mDNSResponder.reloaded"

func TestParsePrintReadsTheTopLevelJob(t *testing.T) {
	j, err := ParsePrint([]byte(printRunning), mdnsLabel)
	require.NoError(t, err)
	// The coalitions nested below say "state = active"; only the job's own
	// one-tab lines count.
	require.Equal(t, Job{State: "running", PID: 536, Runs: 1, Username: "_mdnsresponder"}, j)
}

func TestParsePrintReadsAJobThatIsNotRunning(t *testing.T) {
	out := "system/" + mdnsLabel + " = {\n\tstate = not running\n\tusername = agent1\n\truns = 3\n\tlast exit code = 0\n}\n"
	j, err := ParsePrint([]byte(out), mdnsLabel)
	require.NoError(t, err)
	require.Equal(t, Job{State: "not running", PID: 0, Runs: 3, Username: "agent1"}, j)
}

// A reading the parser cannot stand behind is refused, never read as a pid
// of zero or as another job's pid.
func TestParsePrintRefuses(t *testing.T) {
	head := "system/" + mdnsLabel + " = {\n"
	for name, out := range map[string]string{
		"another job":             strings.Replace(printRunning, mdnsLabel, "com.apple.other", 1),
		"another domain":          strings.Replace(printRunning, "system/", "gui/501/", 1),
		"no header":               "\tstate = running\n\tpid = 5\n\truns = 1\n\tusername = a\n}\n",
		"no closing brace":        head + "\tstate = running\n\tpid = 5\n\truns = 1\n\tusername = a\n",
		"running without a pid":   head + "\tstate = running\n\truns = 1\n\tusername = a\n}\n",
		"a pid when not running":  head + "\tstate = not running\n\tpid = 5\n\truns = 1\n\tusername = a\n}\n",
		"pid twice":               head + "\tstate = running\n\tpid = 5\n\tpid = 6\n\truns = 1\n\tusername = a\n}\n",
		"state twice":             head + "\tstate = not running\n\tstate = running\n\tpid = 5\n\truns = 1\n\tusername = a\n}\n",
		"pid not a number":        head + "\tstate = running\n\tpid = 5x\n\truns = 1\n\tusername = a\n}\n",
		"pid zero":                head + "\tstate = running\n\tpid = 0\n\truns = 1\n\tusername = a\n}\n",
		"pid negative":            head + "\tstate = running\n\tpid = -1\n\truns = 1\n\tusername = a\n}\n",
		"no runs":                 head + "\tstate = running\n\tpid = 5\n\tusername = a\n}\n",
		"no username":             head + "\tstate = running\n\tpid = 5\n\truns = 1\n}\n",
		"no state":                head + "\tpid = 5\n\truns = 1\n\tusername = a\n}\n",
		"text after the job":      head + "\tstate = running\n\tpid = 5\n\truns = 1\n\tusername = a\n}\nsystem/x = {\n}\n",
		"a bad request":           "Bad request.\nCould not find service \"" + mdnsLabel + "\" in domain for system\n",
		"empty":                   "",
		"pid in a nested section": head + "\tstate = running\n\truns = 1\n\tusername = a\n\tsockets = {\n\t\tpid = 5\n\t}\n}\n",
	} {
		_, err := ParsePrint([]byte(out), mdnsLabel)
		require.Error(t, err, name)
	}
}
