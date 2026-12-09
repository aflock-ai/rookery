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

//go:build windows

// jade:ring local

package cli

import (
	"encoding/base64"
	"encoding/binary"
	"os/exec"
	"strings"
	"testing"
	"unicode/utf16"
)

// The printed Windows line, read by the real PowerShell: each hostile value
// reaches the command as itself (#25477). The name starts with TestDaemon so
// the cilockd Windows legs, which run only the cli tests CILOCKD_CLI_RUN
// names (.github/workflows/cilockd-matrix.yml), run it.
func TestDaemonMCPConfigLineReadsBackInPowerShell(t *testing.T) {
	ps, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Fatalf("no Windows PowerShell on this Windows host: %v", err)
	}
	old := mcpConfigGOOS
	t.Cleanup(func() { mcpConfigGOOS = old })
	mcpConfigGOOS = goosWindows
	// A script block reads its arguments with PowerShell's own parser, as a
	// command line pasted into the prompt is read; each comes back base64 so
	// the comparison is of bytes, not of a console's rendering.
	script := `& { foreach ($a in $args) { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$a)) } } ` + shellJoin(psHostile...)
	u := utf16.Encode([]rune(script))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	out, err := exec.Command(ps, "-NoProfile", "-NonInteractive", "-EncodedCommand", base64.StdEncoding.EncodeToString(b)).Output()
	if err != nil {
		t.Fatalf("powershell: %v", err)
	}
	var got []string
	for _, line := range strings.Fields(string(out)) {
		v, err := base64.StdEncoding.DecodeString(line)
		if err != nil {
			t.Fatalf("output %q: %v", out, err)
		}
		got = append(got, string(v))
	}
	// The empty value comes back as an empty line, which Fields drops, so the
	// comparison leaves it out on both sides; the rest must match in order.
	var want []string
	for _, v := range psHostile {
		if v != "" {
			want = append(want, v)
		}
	}
	var gotNonEmpty []string
	for _, v := range got {
		if v != "" {
			gotNonEmpty = append(gotNonEmpty, v)
		}
	}
	if strings.Join(gotNonEmpty, "\x00") != strings.Join(want, "\x00") {
		t.Errorf("PowerShell read\n%q\nwant\n%q", gotNonEmpty, want)
	}
}
