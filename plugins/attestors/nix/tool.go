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
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// storeTool is what the attestor asks of Nix: which paths a profile needs,
// and what Nix's database says each one hashes to. Both answers are claims
// of the database; the attestor recomputes the hashes from the bytes.
//
// The closure comes from `nix-store --query --requisites`, not from reading
// the SQLite database (/nix/var/nix/db/db.sqlite, tables ValidPaths and Refs)
// directly. Reading the database would need a SQLite engine linked into every
// cilock build, a file lock held against the daemon, and a schema that Nix
// owns and has migrated before; the command is the interface Nix supports,
// follows NIX_REMOTE and a non-default store, and returns the same rows. The
// database is not the trust root either way (it is root-writable), which is
// why every path's hash is recomputed.
type storeTool interface {
	Version(ctx context.Context) (string, error)
	// Requisites returns root and every path it references, transitively.
	Requisites(ctx context.Context, root string) ([]string, error)
	// Hashes returns the database's narHash for each path, in the spelling nix-store prints.
	Hashes(ctx context.Context, paths []string) ([]string, error)
}

// execTool runs the nix-store binary at bin.
type execTool struct {
	bin string
}

// storeArgs open the host's own store read-only, directly, not through a daemon. The attestor only reads,
// the daemon may not serve the user running the step (allowed-users), and the answer must come from the
// same local store whose paths are hashed. read-only-local-store is an experimental feature that must be
// named for the query to be accepted.
var storeArgs = []string{"--store", "local?read-only=true", "--extra-experimental-features", "read-only-local-store"}

// queryEnv is the whole environment of a query. Nothing is inherited: a dev shell's LD_PRELOAD, library
// paths, NIX_CONFIG or plugin overrides (plugin-files loads code into nix-store) must not reach it. PATH is the
// trusted binary's own directory; HOME is a private empty directory so no user nix.conf is read from it.
func (t execTool) queryEnv(home string) []string {
	env := []string{"PATH=" + filepath.Dir(t.bin), "HOME=" + home, "LC_ALL=C"}
	return env
}

// queryTempDir is where the query's throwaway home is made. It is named here, not taken from TMPDIR: a
// project's dev shell sets TMPDIR, and could point it at a directory it controls and swap the home's
// contents (a nix.conf) before Nix reads them.
const queryTempDir = "/tmp"

// makeQueryHome makes the empty directory the query runs with as HOME.
func makeQueryHome() (string, error) {
	return os.MkdirTemp(queryTempDir, "nixquery")
}

func (t execTool) run(ctx context.Context, args ...string) (string, error) {
	home, err := makeQueryHome()
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(home) }()
	cmd := exec.CommandContext(ctx, t.bin, args...) //nolint:gosec // G204: the verified nix-store binary, with arguments that are store paths already validated
	// Nix installs one program, nix, and links nix-store to it; it picks its role from argv[0]. t.bin is the
	// verified target of that link, so it is started under the name nix-store.
	cmd.Args = append([]string{"nix-store"}, args...)
	cmd.Env = t.queryEnv(home)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if len(msg) > 512 {
			msg = msg[:512]
		}
		return "", fmt.Errorf("%s %s: %w: %s", t.bin, strings.Join(args[:min(len(args), 2)], " "), err, msg)
	}
	return out.String(), nil
}

func (t execTool) Version(ctx context.Context) (string, error) {
	out, err := t.run(ctx, "--version")
	return strings.TrimSpace(out), err
}

func (t execTool) Requisites(ctx context.Context, root string) ([]string, error) {
	out, err := t.run(ctx, append([]string{"--query", "--requisites", root}, storeArgs...)...)
	if err != nil {
		return nil, err
	}
	return strings.Fields(out), nil
}

func (t execTool) Hashes(ctx context.Context, paths []string) ([]string, error) {
	args := append(append([]string{"--query", "--hash"}, paths...), storeArgs...)
	out, err := t.run(ctx, args...)
	if err != nil {
		return nil, err
	}
	lines := strings.Fields(out)
	if len(lines) != len(paths) {
		return nil, fmt.Errorf("nix-store --query --hash: %d answers for %d paths", len(lines), len(paths))
	}
	return lines, nil
}

// storeBase is "<32 characters of Nix base-32>-<name>".
var storeBase = regexp.MustCompile(`^[0-9a-df-np-sv-z]{32}-[A-Za-z0-9+._?=-]+$`)

// storePathOf returns p when it is exactly one store object directly under
// storeDir. A path that is not is never opened or hashed.
func storePathOf(storeDir, p string) (string, bool) {
	rest, ok := strings.CutPrefix(p, storeDir+"/")
	if !ok || !storeBase.MatchString(rest) {
		return "", false
	}
	return p, true
}

// storePrefix returns the store object p lies in or is, for a path such as a
// PATH entry /nix/store/<hash>-name/bin.
func storePrefix(storeDir, p string) (string, bool) {
	rest, ok := strings.CutPrefix(p, storeDir+"/")
	if !ok {
		return "", false
	}
	// A path that climbs or stands still resolves, in the shell that looks the command up, to something other
	// than the object it starts with. Repeated and trailing separators change nothing and are let through.
	for _, part := range strings.Split(rest, "/") {
		if part == "." || part == ".." {
			return "", false
		}
	}
	base, _, _ := strings.Cut(rest, "/")
	return storePathOf(storeDir, storeDir+"/"+base)
}

func sortedUnique(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	w := 0
	for i, s := range out {
		if i == 0 || s != out[i-1] {
			out[w] = s
			w++
		}
	}
	return out[:w]
}
