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

package testhome

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	os.Exit(Main(m))
}

// pendingHarness names a cilock test package that may run without the
// harness, with why. It is empty: every cilock test package installs it
// (#11258). An entry is an exception a reviewer has to accept, and a listed
// package that gains the harness must leave the list.
var pendingHarness = map[string]string{}

// TestEveryCilockTestPackageInstallsTheHarness walks every directory of the
// cilock module that holds a _test.go file and requires a TestMain that calls
// testhome.Main or testhome.Isolate, unless the package is pending.
func TestEveryCilockTestPackageInstallsTheHarness(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("%s is not the cilock module root: %v", root, err)
	}
	dirs, err := harnessByDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(dirs) < 30 {
		t.Fatalf("found %d cilock test packages; the walk is broken, not the tree", len(dirs))
	}
	names := make([]string, 0, len(dirs))
	for d := range dirs {
		names = append(names, d)
	}
	sort.Strings(names)
	for _, d := range names {
		_, pending := pendingHarness[d]
		switch {
		case !dirs[d] && !pending:
			t.Errorf("%s: no TestMain calls testhome.Main or testhome.Isolate, so its tests can reach the machine's cilock credential store; add `func TestMain(m *testing.M) { os.Exit(testhome.Main(m)) }`", d)
		case dirs[d] && pending:
			t.Errorf("%s installs the harness now; remove it from pendingHarness (the list only shrinks)", d)
		}
	}
	for d := range pendingHarness {
		if _, ok := dirs[d]; !ok {
			t.Errorf("pendingHarness names %s, which holds no cilock test file; remove it", d)
		}
	}
}

// harnessByDir maps each module-relative directory holding a _test.go file
// to whether one of its test files declares a TestMain that installs the
// harness.
func harnessByDir(root string) (map[string]bool, error) {
	dirs := map[string]bool{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && outsideCilock(p, d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, filepath.Dir(p))
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		src, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		ok, err := installsHarness(p, src)
		if err != nil {
			return err
		}
		dirs[rel] = dirs[rel] || ok
		return nil
	})
	return dirs, err
}

// outsideCilock reports whether the walk skips directory p: hidden trees,
// testdata, vendor, and a nested module, which is not cilock.
func outsideCilock(p, name string) bool {
	if strings.HasPrefix(name, ".") || name == "testdata" || name == "vendor" {
		return true
	}
	_, err := os.Stat(filepath.Join(p, "go.mod"))
	return err == nil
}

// installsHarness reports whether src declares a TestMain whose body calls
// testhome.Main or testhome.Isolate (Main or Isolate inside this package).
func installsHarness(name string, src []byte) (bool, error) {
	f, err := parser.ParseFile(token.NewFileSet(), name, src, parser.SkipObjectResolution)
	if err != nil {
		return false, err
	}
	local := f.Name.Name == "testhome"
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Name.Name != "TestMain" || fn.Body == nil {
			continue
		}
		found := false
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			switch fun := call.Fun.(type) {
			case *ast.SelectorExpr:
				if x, ok := fun.X.(*ast.Ident); ok && x.Name == "testhome" && (fun.Sel.Name == "Main" || fun.Sel.Name == "Isolate") {
					found = true
				}
			case *ast.Ident:
				if local && (fun.Name == "Main" || fun.Name == "Isolate") {
					found = true
				}
			}
			return !found
		})
		if found {
			return true, nil
		}
	}
	return false, nil
}

// TestInstallsHarnessRecognisesOnlyAHarnessedTestMain holds the detector to
// the cases it must tell apart, so the walk above cannot pass by recognising
// nothing or everything.
func TestInstallsHarnessRecognisesOnlyAHarnessedTestMain(t *testing.T) {
	for _, c := range []struct {
		name string
		src  string
		want bool
	}{
		{"Main", "package p\nfunc TestMain(m *testing.M) { os.Exit(testhome.Main(m)) }", true},
		{"Isolate", "package p\nfunc TestMain(m *testing.M) { _, done, _ := testhome.Isolate(); c := m.Run(); done(); os.Exit(c) }", true},
		{"egress guard only", "package p\nfunc TestMain(m *testing.M) { os.Exit(egressguard.Run(m)) }", false},
		{"bare m.Run", "package p\nfunc TestMain(m *testing.M) { os.Exit(m.Run()) }", false},
		{"no TestMain", "package p\nfunc TestX(t *testing.T) {}", false},
		{"harness outside TestMain", "package p\nfunc helper(m *testing.M) int { return testhome.Main(m) }\nfunc TestMain(m *testing.M) { os.Exit(m.Run()) }", false},
		{"another package's Main", "package p\nfunc TestMain(m *testing.M) { os.Exit(other.Main(m)) }", false},
		{"unqualified Main outside testhome", "package p\nfunc TestMain(m *testing.M) { os.Exit(Main(m)) }", false},
		{"unqualified Main inside testhome", "package testhome\nfunc TestMain(m *testing.M) { os.Exit(Main(m)) }", true},
		{"method named TestMain", "package p\nfunc (s S) TestMain(m *testing.M) { os.Exit(testhome.Main(m)) }", false},
	} {
		got, err := installsHarness(c.name+"_test.go", []byte(c.src))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got != c.want {
			t.Errorf("%s: installsHarness = %v, want %v", c.name, got, c.want)
		}
	}
}

// TestMainIsolatesTheCredentialStore checks what this package's own TestMain
// did: the store a test would resolve by default is inside a fresh HOME.
func TestMainIsolatesTheCredentialStore(t *testing.T) {
	home := os.Getenv("HOME")
	if !strings.HasPrefix(filepath.Base(home), "cilock-test-home-") {
		t.Fatalf("HOME=%q is not a testhome directory", home)
	}
	if _, set := os.LookupEnv("CILOCK_STATE_DIR"); set {
		t.Fatal("CILOCK_STATE_DIR from the environment reaches the tests; it names the machine's credential store")
	}
	if v := os.Getenv("XDG_CONFIG_HOME"); !strings.HasPrefix(v, home) {
		t.Errorf("XDG_CONFIG_HOME=%q is outside the isolated home %q", v, home)
	}
	cfg, err := os.UserConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(cfg, home) {
		t.Fatalf("os.UserConfigDir()=%q resolves outside the isolated home %q", cfg, home)
	}
	if _, err := os.Stat(filepath.Join(cfg, "cilock")); !os.IsNotExist(err) {
		t.Fatalf("a cilock store under %s exists before any test wrote one (err=%v)", cfg, err)
	}
	for _, k := range []string{"GOMODCACHE", "GOCACHE"} {
		if v := os.Getenv(k); v == "" || strings.HasPrefix(v, home) {
			t.Errorf("%s=%q: the go caches must stay pinned outside the isolated home", k, v)
		}
	}
}

// TestIsolateKeepsAChildsChosenEnvironment re-runs this test binary as a
// child, the way internal/auth reads a store from a second process. The
// parent chose CILOCK_STATE_DIR on purpose; the child's TestMain must hand it
// through, keep the parent's HOME, and leave that HOME in place when it exits.
func TestIsolateKeepsAChildsChosenEnvironment(t *testing.T) {
	if os.Getenv("TESTHOME_CHILD") == "1" {
		t.Skip("the child half runs in TestIsolateChildHalf")
	}
	state := t.TempDir()
	t.Setenv("CILOCK_STATE_DIR", state)
	home := os.Getenv("HOME")
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(binary, "-test.run=^TestIsolateChildHalf$", "-test.count=1")
	child.Env = append(os.Environ(), "TESTHOME_CHILD=1", "TESTHOME_WANT_STATE="+state, "TESTHOME_WANT_HOME="+home)
	if out, err := child.CombinedOutput(); err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	if _, err := os.Stat(home); err != nil {
		t.Fatalf("the child removed the parent's isolated HOME %s: %v", home, err)
	}
}

func TestIsolateChildHalf(t *testing.T) {
	if os.Getenv("TESTHOME_CHILD") != "1" {
		t.Skip("only TestIsolateKeepsAChildsChosenEnvironment runs this")
	}
	if got, want := os.Getenv("CILOCK_STATE_DIR"), os.Getenv("TESTHOME_WANT_STATE"); got != want {
		t.Errorf("CILOCK_STATE_DIR=%q in the child, want the parent's %q", got, want)
	}
	if got, want := os.Getenv("HOME"), os.Getenv("TESTHOME_WANT_HOME"); got != want {
		t.Errorf("HOME=%q in the child, want the parent's %q", got, want)
	}
}

// TestInheritedIsolationTrustsOnlyALiveHarnessHome: the marker that lets a
// child skip isolation must not be a bypass. A stale or hand-set value, or
// one naming something this harness did not make, isolates as usual.
func TestInheritedIsolationTrustsOnlyALiveHarnessHome(t *testing.T) {
	live, err := os.MkdirTemp("", "cilock-test-home-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(live) })
	other, err := os.MkdirTemp("", "not-a-test-home-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(other) })
	file := filepath.Join(os.TempDir(), filepath.Base(live)+"-file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(file) })
	nested := filepath.Join(live, "cilock-test-home-nested")
	if err := os.Mkdir(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, marker string
		want         bool
	}{
		{"unset", "", false},
		{"live harness home", live, true},
		{"removed harness home", live + "-gone", false},
		{"a temp dir the harness did not name", other, false},
		{"a file with the harness name", file, false},
		{"a harness name outside the temp dir", nested, false},
		{"a relative harness name", filepath.Base(live), false},
	} {
		if got := inheritedIsolation(c.marker); got != c.want {
			t.Errorf("%s: inheritedIsolation(%q) = %v, want %v", c.name, c.marker, got, c.want)
		}
	}
}

// TestIsolateWorksWithNoHome re-runs this test binary with an environment
// that names no HOME, the way internal/safefs execs its own binary with only
// the variables it needs. The harness must still isolate rather than refuse
// to start: the merge-queue ring caught it exiting "$HOME is not defined".
func TestIsolateWorksWithNoHome(t *testing.T) {
	if os.Getenv("TESTHOME_NOHOME_CHILD") == "1" {
		t.Skip("the child half runs in TestIsolateNoHomeChildHalf")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// A stand-in for the machine's real stores, reachable through every
	// variable the child still has once HOME is gone: the XDG config home and
	// an explicit cilock state directory, with docker, aws and gh credentials
	// planted where those tools look.
	realStore := t.TempDir()
	for _, f := range []string{
		".config/gh/hosts.yml", ".docker/config.json", ".aws/credentials",
		"state/agent-credentials.json", ".config/cilock/agent-credentials.json",
	} {
		p := filepath.Join(realStore, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("real secret"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	child := exec.Command(binary, "-test.run=^TestIsolateNoHomeChildHalf$", "-test.count=1")
	child.Env = []string{
		"TESTHOME_NOHOME_CHILD=1", "TESTHOME_REAL=" + realStore, "TMPDIR=" + os.TempDir(),
		"XDG_CONFIG_HOME=" + filepath.Join(realStore, ".config"),
		"CILOCK_STATE_DIR=" + filepath.Join(realStore, "state"),
	}
	if out, err := child.CombinedOutput(); err != nil {
		t.Fatalf("a test binary started with no HOME did not run isolated: %v\n%s", err, out)
	}
}

func TestIsolateNoHomeChildHalf(t *testing.T) {
	if os.Getenv("TESTHOME_NOHOME_CHILD") != "1" {
		t.Skip("only TestIsolateWorksWithNoHome runs this")
	}
	realStore := os.Getenv("TESTHOME_REAL")
	home := os.Getenv("HOME")
	if !strings.HasPrefix(filepath.Base(home), "cilock-test-home-") {
		t.Fatalf("HOME=%q in a child started with none; the harness did not isolate it", home)
	}
	if v, set := os.LookupEnv("CILOCK_STATE_DIR"); set {
		t.Errorf("CILOCK_STATE_DIR=%q survived isolation; it names the real store", v)
	}
	userHome, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := os.UserConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	// Every place a credential store is found from HOME or the config
	// directory must resolve inside the isolated home, and none may reach
	// the planted real store.
	for _, p := range []string{
		filepath.Join(cfg, "gh", "hosts.yml"),
		filepath.Join(userHome, ".docker", "config.json"),
		filepath.Join(userHome, ".aws", "credentials"),
		filepath.Join(cfg, "cilock", "agent-credentials.json"),
	} {
		if !strings.HasPrefix(p, home) {
			t.Errorf("%s resolves outside the isolated home %s", p, home)
		}
		if strings.HasPrefix(p, realStore) {
			t.Errorf("%s reaches the real store under %s", p, realStore)
		}
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s exists in a fresh isolated home (err=%v)", p, err)
		}
	}
}

// TestIsolateDropsTheRunnersCIIdentity re-runs this test binary the way a
// GitHub Actions job starts `go test`: with the runner's CI identity in the
// environment and no isolation marker. Every variable a CI identity reaches
// cilock through must be gone by the time a test runs. With
// ACTIONS_ID_TOKEN_REQUEST_URL left set, `--archivista-oidc` defaulted on and
// every test that built an Archivista client asked the runner for a job
// token, failing in the merge queue and nowhere else.
func TestIsolateDropsTheRunnersCIIdentity(t *testing.T) {
	if os.Getenv("TESTHOME_CI_CHILD") == "1" {
		t.Skip("the child half runs in TestIsolateCIChildHalf")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(binary, "-test.run=^TestIsolateCIChildHalf$", "-test.count=1", "-test.v")
	child.Env = []string{"TESTHOME_CI_CHILD=1", "TMPDIR=" + os.TempDir(), "HOME=" + os.Getenv("HOME")}
	for _, k := range AmbientCIIdentityEnv() {
		child.Env = append(child.Env, k+"=from-the-runner")
	}
	out, err := child.CombinedOutput()
	if err != nil {
		t.Fatalf("the child saw the runner's CI identity: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "--- PASS: TestIsolateCIChildHalf") {
		t.Fatalf("the child half did not run:\n%s", out)
	}
}

func TestIsolateCIChildHalf(t *testing.T) {
	if os.Getenv("TESTHOME_CI_CHILD") != "1" {
		t.Skip("only TestIsolateDropsTheRunnersCIIdentity runs this")
	}
	for _, k := range AmbientCIIdentityEnv() {
		if v, set := os.LookupEnv(k); set {
			t.Errorf("%s=%q survived isolation", k, v)
		}
	}
}

// The list names every variable cilock reads a CI identity from.
func TestAmbientCIIdentityEnvNamesEveryCIIdentitySource(t *testing.T) {
	names := AmbientCIIdentityEnv()
	for _, k := range []string{
		"ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "GITHUB_ACTIONS",
		"GITLAB_CI", "CI_JOB_JWT", "CI_JOB_JWT_V2", "SIGSTORE_ID_TOKEN",
	} {
		if !slices.Contains(names, k) {
			t.Errorf("AmbientCIIdentityEnv() omits %s", k)
		}
	}
}
