//go:build unix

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

package nix

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// fakeNixStore writes a nix-store stand-in: a shell script that answers the
// three queries the attestor makes from files next to it. It exercises the
// real exec path (argv, output parsing) without Nix.
func fakeNixStore(t *testing.T, reqs map[string][]string, hashes map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	var script strings.Builder
	script.WriteString("#!/bin/sh\n")
	script.WriteString("echo \"$@\" >> \"" + filepath.Join(dir, "argv.log") + "\"\n")
	script.WriteString("case \"$1 $2\" in\n")
	script.WriteString("  \"--version \") echo 'nix-store (Nix) 2.24.9';;\n")
	script.WriteString("  \"--query --requisites\")\n    case \"$3\" in\n")
	for root, rs := range reqs {
		fmt.Fprintf(&script, "      %s) printf '%%s\\n' %s", root, root)
		for _, r := range rs {
			script.WriteString(" " + r)
		}
		script.WriteString(";;\n")
	}
	script.WriteString("      *) echo \"error: path '$3' is not valid\" >&2; exit 1;;\n    esac;;\n")
	script.WriteString("  \"--query --hash\")\n    shift 2\n    n=$(($# - 4)); i=0\n    for p in \"$@\"; do\n      i=$((i + 1)); [ $i -gt $n ] && break\n      case \"$p\" in\n")
	for p, h := range hashes {
		fmt.Fprintf(&script, "        %s) echo '%s';;\n", p, h)
	}
	script.WriteString("        *) echo \"error: path '$p' is not valid\" >&2; exit 1;;\n      esac\n    done;;\n")
	script.WriteString("  *) echo unexpected \"$@\" >&2; exit 2;;\nesac\n")
	bin := filepath.Join(dir, "nix-store")
	require.NoError(t, os.WriteFile(bin, []byte(script.String()), 0o755))
	require.NoError(t, os.Chmod(bin, 0o755))
	return bin
}

func TestExecToolErrorsCarryNixStoreStderr(t *testing.T) {
	bin := fakeNixStore(t, nil, nil)
	tool := execTool{bin: bin}
	_, err := tool.Requisites(t.Context(), "/nix/store/x")
	require.Error(t, err)
	require.Contains(t, err.Error(), "is not valid")

	_, err = tool.Hashes(t.Context(), []string{"/nix/store/y"})
	require.Error(t, err)
}

func TestExecToolRefusesAShortAnswer(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "nix-store")
	require.NoError(t, os.WriteFile(bin, []byte("#!/bin/sh\necho sha256:abc\n"), 0o755))
	require.NoError(t, os.Chmod(bin, 0o755))
	_, err := execTool{bin: bin}.Hashes(t.Context(), []string{"/a", "/b"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "1 answers for 2 paths")
}

// Nix installs one program and links nix-store to it. The
// verified target is started under the name nix-store, or it starts as `nix`
// and rejects the query.
func TestMulticallNixStoreIsStartedAsNixStore(t *testing.T) {
	self, err := os.Executable()
	require.NoError(t, err)
	dir := t.TempDir()
	bin := filepath.Join(dir, "profile", "bin")
	require.NoError(t, os.MkdirAll(bin, 0o755))
	require.NoError(t, os.Symlink(self, filepath.Join(bin, "nix-store")))

	resolved, err := trustedNixStore([]string{filepath.Join(bin, "nix-store")}, dir, func(p string, _ string) (string, error) { return filepath.EvalSymlinks(p) })
	require.NoError(t, err)
	require.NotEqual(t, "nix-store", filepath.Base(resolved), "the verified target is the multicall binary, under its own name")

	tool := execTool{bin: resolved}
	v, err := tool.Version(t.Context())
	require.NoError(t, err, "the multicall binary must be started as nix-store")
	require.Contains(t, v, "nix-store (Nix) 2.99")
	reqs, err := tool.Requisites(t.Context(), "/nix/store/x")
	require.NoError(t, err)
	require.Equal(t, []string{"/nix/store/x"}, reqs)
}

// The query runs with an environment the runner controls.
// A dev shell's LD_PRELOAD, library paths and Nix configuration overrides do
// not reach it.
func TestQueryEnvironmentIsMinimal(t *testing.T) {
	self, err := os.Executable()
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, os.Symlink(self, filepath.Join(dir, "nix-store")))

	for k, v := range map[string]string{
		"LD_PRELOAD": "/tmp/evil.so", "LD_LIBRARY_PATH": "/tmp/lib", "DYLD_INSERT_LIBRARIES": "/tmp/e.dylib",
		"NIX_CONFIG": "plugin-files = /tmp/p.so", "NIX_CONF_DIR": "/tmp/c", "NIX_USER_CONF_FILES": "/tmp/u",
		"NIX_PLUGINS": "/tmp/p", "NIX_STATE_DIR": "/tmp/s", "NIX_STORE_DIR": "/tmp/st", "NIX_REMOTE": "ssh://h.example.org",
		"GCONV_PATH": "/tmp/g", "HOME": "/home/someone",
	} {
		t.Setenv(k, v)
	}
	v, err := execTool{bin: filepath.Join(dir, "nix-store")}.Version(t.Context())
	require.NoError(t, err)
	_, env, _ := strings.Cut(v, "env=")
	have := map[string]bool{}
	for _, k := range strings.Split(strings.TrimSpace(env), ",") {
		have[k] = true
	}
	for _, bad := range []string{"LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "NIX_CONFIG", "NIX_CONF_DIR", "NIX_USER_CONF_FILES", "NIX_PLUGINS", "NIX_STATE_DIR", "NIX_STORE_DIR", "NIX_REMOTE", "GCONV_PATH"} {
		require.False(t, have[bad], "%s reached the nix-store query", bad)
	}
	require.True(t, have["PATH"], "PATH comes from the trusted binary's directory")
}

func TestVerifyNixStoreRefusesWhatIsNotTheRunners(t *testing.T) {
	storeDir := t.TempDir()
	inStore := filepath.Join(storeDir, "0123456789abcdfghijklmnpqrsvwxyz-nix-2.24", "bin")
	require.NoError(t, os.MkdirAll(inStore, 0o755))
	bin := filepath.Join(inStore, "nix-store")
	require.NoError(t, os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755))

	// Outside the store directory.
	outside := filepath.Join(t.TempDir(), "nix-store")
	require.NoError(t, os.WriteFile(outside, []byte("#!/bin/sh\n"), 0o755))
	_, err := verifyNixStore(outside, storeDir)
	require.Error(t, err)
	require.Contains(t, err.Error(), "not under")

	// A link into the store resolves to its target, which is judged.
	link := filepath.Join(t.TempDir(), "nix-store")
	require.NoError(t, os.Symlink(outside, link))
	_, err = verifyNixStore(link, storeDir)
	require.Error(t, err, "a link to a file outside the store")

	// In the store: it qualifies exactly when root owns it. A test user does, so it is refused; a root
	// run (the queue ring) owns the file, and it passes.
	fi, err := os.Stat(bin)
	require.NoError(t, err)
	owner, ok := ownerUID(fi)
	require.True(t, ok)
	_, err = verifyNixStore(bin, storeDir)
	if owner == 0 {
		require.NoError(t, err)
	} else {
		require.Error(t, err)
		require.Contains(t, err.Error(), "owned by")
	}

	// Missing.
	_, err = verifyNixStore(filepath.Join(storeDir, "absent"), storeDir)
	require.Error(t, err)

	// A candidate list with nothing usable yields nothing.
	_, err = trustedNixStore([]string{outside, link}, storeDir, verifyNixStore)
	require.Error(t, err)
}

// storeTool is what the attestor asks of Nix; the exec tool is the real one.
var _ storeTool = execTool{}

func TestQueryAsksTheHostStoreReadOnlyNotTheDaemon(t *testing.T) {
	require.Equal(t, []string{"--store", "local?read-only=true", "--extra-experimental-features", "read-only-local-store"}, storeArgs)

	// What counts is what the executable was given, for each query.
	root := "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-root"
	bin := fakeNixStore(t, map[string][]string{root: nil}, map[string]string{root: "sha256:" + strings.Repeat("a", 64)})
	tool := execTool{bin: bin}
	_, err := tool.Requisites(t.Context(), root)
	require.NoError(t, err)
	_, err = tool.Hashes(t.Context(), []string{root})
	require.NoError(t, err)
	log, err := os.ReadFile(filepath.Join(filepath.Dir(bin), "argv.log"))
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(string(log)), "\n")
	require.Len(t, lines, 2)
	for i, want := range []string{"--query --requisites " + root, "--query --hash " + root} {
		require.True(t, strings.HasPrefix(lines[i], want), lines[i])
		require.True(t, strings.HasSuffix(lines[i], strings.Join(storeArgs, " ")), "query %d is not read-only: %s", i, lines[i])
	}
}

// The query's home is made under a directory the runner names, not under the TMPDIR of a dev shell, which a
// project can point at a directory it controls.
func TestQueryHomeIgnoresTMPDIR(t *testing.T) {
	project := t.TempDir()
	t.Setenv("TMPDIR", project)
	home, err := makeQueryHome()
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	require.False(t, strings.HasPrefix(home, project), "the home %s is under the TMPDIR %s", home, project)
	require.DirExists(t, home)
}

// What is judged is what is run: the verification hands back the path it checked.
func TestTrustedNixStoreReturnsWhatWasVerified(t *testing.T) {
	cand := filepath.Join(t.TempDir(), "nix-store")
	require.NoError(t, os.WriteFile(cand, nil, 0o755))
	checked := filepath.Join(t.TempDir(), "the-one-that-was-checked")
	got, err := trustedNixStore([]string{cand}, "/nix/store", func(string, string) (string, error) { return checked, nil })
	require.NoError(t, err)
	require.Equal(t, checked, got)
}

func TestTheFixedNixStoreLocationsAreAbsoluteAndNotOnPATH(t *testing.T) {
	require.NotEmpty(t, defaultNixStoreCandidates)
	for _, c := range defaultNixStoreCandidates {
		require.True(t, filepath.IsAbs(c), c)
		require.Equal(t, "nix-store", filepath.Base(c))
	}
}
