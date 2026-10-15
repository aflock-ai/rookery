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

package main

import (
	"io"
	"os"
	"slices"
	"strings"
	"testing"
)

// The cicd preset is CI provenance only, so a build from it has no maven or
// docker attestor, although the stock cilock ships both. A pipeline written
// for the stock binary ("-a environment,git,jenkins,maven") then fails on a
// cicd build (Adobe POC finding F2). The help says so; this keeps the help
// true if the preset changes.
func TestCICDPresetHelpNamesWhatItLacks(t *testing.T) {
	const attestors = "github.com/aflock-ai/rookery/plugins/attestors/"
	for _, name := range []string{"maven", "docker"} {
		if slices.Contains(presets["cicd"], attestors+name) {
			t.Errorf("the cicd preset now includes %s: update the cicd line of showUsage and the Presets docs", name)
		}
		if !slices.Contains(presets["all"], attestors+name) {
			t.Errorf("the all preset, which the help offers instead, lacks %s", name)
		}
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = w
	showUsage()
	os.Stdout = stdout
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	usage, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"maven, docker", "--preset all", "cilock attestors list"} {
		if !strings.Contains(string(usage), want) {
			t.Errorf("usage does not say %q:\n%s", want, usage)
		}
	}
}
