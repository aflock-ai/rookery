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

	"github.com/stretchr/testify/require"
)

func TestParseDropInAcceptsOnlyWhatRenderWrites(t *testing.T) {
	spec := AgentSpec{User: "agent1", Workspace: "/srv/agents/agent1"}
	good, err := RenderDropIn(spec)
	require.NoError(t, err)
	parsed, err := ParseDropIn([]byte(good))
	require.NoError(t, err)
	require.Equal(t, spec, parsed)

	for name, bad := range map[string]string{
		"extra exec":    good + "ExecStartPre=+/bin/sh -c id\n",
		"user root":     strings.Replace(good, "User=agent1", "User=root", 1),
		"crlf":          strings.ReplaceAll(good, "\n", "\r\n"),
		"trailing ws":   strings.Replace(good, "User=agent1", "User=agent1 ", 1),
		"no newline":    strings.TrimSuffix(good, "\n"),
		"rw mismatch":   strings.Replace(good, "ReadWritePaths=/srv/agents/agent1", "ReadWritePaths=/", 1),
		"dup user":      good + "User=agent1\n",
		"reordered":     strings.Replace(good, "User=agent1\nWorkingDirectory=/srv/agents/agent1\n", "WorkingDirectory=/srv/agents/agent1\nUser=agent1\n", 1),
		"no comment":    strings.SplitN(good, "\n", 2)[1],
		"empty":         "",
		"second header": good + "[Unit]\n",
		"bad workspace": strings.ReplaceAll(good, "/srv/agents/agent1", "/home/agent1"),
		"nul":           good + "\x00",
	} {
		_, err := ParseDropIn([]byte(bad))
		require.Error(t, err, name)
	}
}

// The node launches only when the manager reports exactly the drop-in this
// package wrote for that user, and the template it shipped. A top-level
// service.d drop-in, a second file, or an edited template is refused.
func TestCheckUnitFilesRefusesAnythingButTheRenderedSet(t *testing.T) {
	spec := AgentSpec{User: "agent1", Workspace: "/srv/a"}
	dropin, err := RenderDropIn(spec)
	require.NoError(t, err)
	path, err := DropInPath("agent1")
	require.NoError(t, err)
	good := []DropInFile{{Path: path, Content: []byte(dropin)}}

	got, err := CheckUnitFiles("agent1", TemplatePath, []byte(Template), good)
	require.NoError(t, err)
	require.Equal(t, spec, got)

	for name, tc := range map[string]struct {
		user, fragment string
		template       string
		dropins        []DropInFile
	}{
		"no dropin":       {"agent1", TemplatePath, Template, nil},
		"global dropin":   {"agent1", TemplatePath, Template, append(append([]DropInFile(nil), good...), DropInFile{Path: "/etc/systemd/system/service.d/x.conf", Content: []byte("[Service]\n")})},
		"other user path": {"agent2", TemplatePath, Template, good},
		"edited template": {"agent1", TemplatePath, Template + "ExecStartPre=+/bin/true\n", good},
		"moved template":  {"agent1", "/run/systemd/system/cilock-agent@.service", Template, good},
		"user mismatch":   {"agent1", TemplatePath, Template, []DropInFile{{Path: path, Content: []byte(strings.Replace(dropin, "User=agent1", "User=agent2", 1))}}},
	} {
		_, err := CheckUnitFiles(tc.user, tc.fragment, []byte(tc.template), tc.dropins)
		require.Error(t, err, name)
	}
}
