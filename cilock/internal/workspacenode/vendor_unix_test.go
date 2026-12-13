// jade:ring local

//go:build unix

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

package workspacenode

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Every shape a module's vendor can take, read as go reads it (os.Stat
// follows links; only a directory vendors): what the fill cannot resolve
// inside the commit's tree stays unknown, and unknown fetches nothing
// (#25662 item 2).
func TestVendorUnresolved(t *testing.T) {
	for _, c := range []struct {
		name  string
		files map[string]string // "-> target" is a link (OUT is a directory beside the tree); a name ending / is a directory
		want  bool
	}{
		{"absent", nil, false},
		{"a directory", map[string]string{"vendor/": ""}, false},
		{"a regular file", map[string]string{"vendor": "#!/bin/sh\ngo mod vendor\n"}, false},
		{"a link to an in-tree directory", map[string]string{"third_party/vendor/": "", "vendor": "-> third_party/vendor"}, false},
		{"a chain of in-tree links to a directory", map[string]string{"third_party/vendor/": "", "v1": "-> third_party/vendor", "v2": "-> v1", "vendor": "-> v2"}, false},
		{"a link to an in-tree file", map[string]string{"vendor.sh": "#!/bin/sh\n", "vendor": "-> vendor.sh"}, false},
		{"a chain of in-tree links to a file", map[string]string{"vendor.sh": "#!/bin/sh\n", "v1": "-> vendor.sh", "vendor": "-> v1"}, false},
		{"an absolute link out of the tree", map[string]string{"vendor": "-> OUT/vendor"}, true},
		{"a relative link out of the tree", map[string]string{"vendor": "-> ../../out/vendor"}, true},
		{"a chain that leaves the tree", map[string]string{"v1": "-> OUT/vendor", "vendor": "-> v1"}, true},
		{"a dangling link", map[string]string{"vendor": "-> nowhere"}, true},
		{"an absolute dangling link", map[string]string{"vendor": "-> /nonexistent/vendor"}, true},
		{"a link loop", map[string]string{"v1": "-> vendor", "vendor": "-> v1"}, true},
		{"a link to itself", map[string]string{"vendor": "-> vendor"}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			tree := filepath.Join(root, "tree")
			dir := filepath.Join(tree, "mod")
			for _, d := range []string{dir, filepath.Join(root, "out", "vendor")} {
				if err := os.MkdirAll(d, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			for f, body := range c.files {
				p := filepath.Join(dir, f)
				if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
					t.Fatal(err)
				}
				switch target, link := strings.CutPrefix(body, "-> "); {
				case link:
					if err := os.Symlink(strings.Replace(target, "OUT", filepath.Join(root, "out"), 1), p); err != nil {
						t.Fatal(err)
					}
				case strings.HasSuffix(f, "/"):
					if err := os.MkdirAll(p, 0o700); err != nil {
						t.Fatal(err)
					}
				default:
					if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			if got := vendorUnresolved(tree, dir); got != c.want {
				t.Errorf("vendorUnresolved = %v, want %v", got, c.want)
			}
		})
	}
}

// A regular file named vendor (a vendoring script) is not vendoring: go
// builds the module from the module cache, so the fill fetches what it
// needs. It used to fetch nothing, and the box then built without its
// dependencies (#25662 item 2).
func TestModCacheFetchesForAModuleWithAVendorFile(t *testing.T) {
	fetchesDep(t, map[string]string{"vendor": "#!/bin/sh\ngo mod vendor\n"})
}

// The same through a chain of in-tree links that ends at a file.
func TestModCacheFetchesThroughAVendorLinkToAFile(t *testing.T) {
	fetchesDep(t, map[string]string{"vendor.sh": "#!/bin/sh\n", "v1": "-> vendor.sh", "vendor": "-> v1"})
}

// Outside a workspace go vendors on the vendor directory alone, a link to
// one in the tree included: with no modules.txt it refuses the build and
// fetches nothing, so the fill must not send the module's private paths to
// the proxy either.
func TestModCacheFetchesNothingForAVendorDirWithoutModulesTxt(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go")
	}
	for name, vendor := range map[string]map[string]string{
		"a directory": {"vendor/corp.example/private/p.go": "package private\n"},
		"an in-tree link": {
			"third_party/vendor/corp.example/private/p.go": "package private\n",
			"vendor": "-> third_party/vendor",
		},
	} {
		t.Run(name, func(t *testing.T) {
			url, asked := recordingProxy(t)
			files := map[string]string{
				"go.mod": "module example.com/app\n\ngo 1.21\n\nrequire corp.example/private v1.0.0\n",
				"app.go": "package app\n\nimport _ \"corp.example/private\"\n",
			}
			for k, v := range vendor {
				files[k] = v
			}
			repo, sha := commitApp(t, files)
			cache := filepath.Join(t.TempDir(), "modcache")
			t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
			m, _ := fillFor(t, repo, cache, goBin, url, "off")
			if _, _, err := m.Fill(context.Background(), sha); err != nil {
				t.Fatal(err)
			}
			if got := asked(); len(got) != 0 {
				t.Fatalf("the fill asked the proxy for a module go would build from vendor: %q", got)
			}
		})
	}
}

func fetchesDep(t *testing.T, extra map[string]string) {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go")
	}
	url, asked := recordingProxy(t)
	files := map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n",
		"app.go": "package app\n\nimport _ \"example.com/dep\"\n",
	}
	for k, v := range extra {
		files[k] = v
	}
	repo, sha := commitApp(t, files)
	cache := filepath.Join(t.TempDir(), "modcache")
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", cache).Run() })
	m, _ := fillFor(t, repo, cache, goBin, url, "off")
	if _, _, err := m.Fill(context.Background(), sha); err != nil {
		t.Fatal(err)
	}
	for _, p := range asked() {
		if strings.Contains(p, "example.com/dep") {
			return
		}
	}
	t.Fatalf("the fill never asked the proxy for the module's dependency: %q", asked())
}
