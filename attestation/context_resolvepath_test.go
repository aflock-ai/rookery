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

package attestation

import (
	"path/filepath"
	"testing"
)

// ResolvePath joins a relative path to the working directory, never to the
// process cwd, and leaves an absolute path alone (#13101).
func TestResolvePath(t *testing.T) {
	wd := t.TempDir()
	ctx, err := NewContext("test", nil, WithWorkingDir(wd))
	if err != nil {
		t.Fatal(err)
	}
	abs := filepath.Join(t.TempDir(), "elsewhere.json")
	for in, want := range map[string]string{
		"report.json":                       filepath.Join(wd, "report.json"),
		filepath.Join("sub", "report.json"): filepath.Join(wd, "sub", "report.json"),
		filepath.Join("..", "sibling.json"): filepath.Join(filepath.Dir(wd), "sibling.json"),
		abs:                                 abs,
	} {
		if got := ctx.ResolvePath(in); got != want {
			t.Errorf("ResolvePath(%q) = %q, want %q", in, got, want)
		}
	}
}
