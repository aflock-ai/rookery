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

package producttest

import (
	"os"
	"path/filepath"
	"testing"
)

// The helper is only useful if it reproduces `cilock run -d <dir>`: a working
// dir that is not the process cwd, and products keyed relative to it.
func TestContextKeysProductsRelativeToAWorkingDirThatIsNotTheCwd(t *testing.T) {
	ctx := Context(t, "application/json", map[string][]byte{"sub/a.json": []byte(`{}`)})
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if ctx.WorkingDir() == cwd {
		t.Fatalf("working dir %q is the process cwd", cwd)
	}
	p, ok := ctx.Products()[filepath.Join("sub", "a.json")]
	if !ok || p.MimeType != "application/json" || len(p.Digest) == 0 {
		t.Fatalf("products = %v", ctx.Products())
	}
	if _, err := os.Stat(filepath.Join(ctx.WorkingDir(), "sub", "a.json")); err != nil {
		t.Fatal(err)
	}
}
