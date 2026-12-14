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

package cilockd

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// What a run executes with, and where. The agent chooses the command
// (docs/design/planned/cilockd-agent-led-gates.md section 3), but not the PATH
// it is found on, the loader, or the environment cilock signs under: the
// Runner builds the environment, executable and directory through these
// functions from the operator's profile, the agent's checked env and the
// registered workspace.

// ciProfileNames are the environment names a run may receive from the
// operator's profile. Anything else the profile offers is dropped.
var ciProfileNames = map[string]bool{
	"PATH": true, "HOME": true, "TMPDIR": true, "LANG": true, "LC_ALL": true, "TZ": true,
	"GOCACHE": true, "GOMODCACHE": true, "GOTMPDIR": true, "GOPATH": true,
}

var ciEnvName = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)

// CIStepEnv builds the environment of a run as NAME=value pairs in name
// order. profile is the operator's, request the agent's checked env. The
// calling agent's process environment is not a parameter, so nothing it
// exports reaches the run. A request name ciEnvDenied refuses, or a malformed
// name or value, is an error, never dropped silently: the run then does not
// start.
func CIStepEnv(profile, request map[string]string) ([]string, error) {
	out := map[string]string{}
	for n, v := range profile {
		if ciProfileNames[n] && ciEnvValueOK(v) {
			out[n] = v
		}
	}
	for n, v := range request {
		if !ciEnvName.MatchString(n) || ciEnvDenied(n) || !ciEnvValueOK(v) {
			return nil, fmt.Errorf("the request sets %q, which a run may not receive", n)
		}
		out[n] = v
	}
	names := make([]string, 0, len(out))
	for n := range out {
		names = append(names, n)
	}
	sort.Strings(names)
	env := make([]string, len(names))
	for i, n := range names {
		env[i] = n + "=" + out[n]
	}
	return env, nil
}

func ciEnvValueOK(v string) bool { return !strings.ContainsRune(v, 0) }

// CIExecutable is the file a step will execute: its absolute path after
// symlinks, and the digest of its bytes. The digest goes into the evidence.
type CIExecutable struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// ResolveCIExecutable finds argv0 the way the daemon does, never the way the
// caller's shell would. A bare name is searched in pathDirs, the operator's
// PATH, in order; a name with a slash must already be absolute. The result
// must lie under root, the operator's toolchain root, and neither the file nor
// any directory from it up to root may be writable by group or other, since a
// file the executing uid can replace is not the file that was measured. wantDigest, when
// the policy pins one, must equal the file's SHA-256. The digest is taken from
// the descriptor the file was opened as, and that descriptor is returned still
// open: the caller executes it (fexecve, or /proc/self/fd) and closes it, so
// the bytes run are the bytes hashed, whatever happens to the path. The owner
// of the file and of every directory up to root must be root or the daemon's
// own account, since an owner can chmod and replace what no mode bit forbids.
func ResolveCIExecutable(argv0, root string, pathDirs []string, wantDigest string) (CIExecutable, *os.File, error) {
	if argv0 == "" || strings.ContainsRune(argv0, 0) {
		return CIExecutable{}, nil, errors.New("empty or malformed executable name")
	}
	root = filepath.Clean(root)
	if !filepath.IsAbs(root) {
		return CIExecutable{}, nil, errors.New("the toolchain root is not absolute")
	}
	// Candidates are symlink-resolved, so the root they are compared with must
	// be too (macOS keeps /var and /tmp behind a symlink).
	canon, err := filepath.EvalSymlinks(root)
	if err != nil {
		return CIExecutable{}, nil, errors.New("the toolchain root cannot be resolved")
	}
	root = canon
	candidates, err := exeCandidates(argv0, pathDirs)
	if err != nil {
		return CIExecutable{}, nil, err
	}
	for _, c := range candidates {
		real, err := filepath.EvalSymlinks(c)
		if err != nil {
			continue
		}
		if li, err := os.Lstat(real); err != nil || !li.Mode().IsRegular() {
			continue // a FIFO or device would block or lie on open
		}
		f, err := openNoBlock(real)
		if err != nil {
			continue
		}
		exe, err := checkCIExecutable(f, real, root, wantDigest)
		if err != nil {
			_ = f.Close()
			return CIExecutable{}, nil, err
		}
		return exe, f, nil
	}
	return CIExecutable{}, nil, errors.New("no executable by that name on the operator's PATH")
}

// exeCandidates is the paths argv0 could name: the one absolute path, or argv0
// under each of the operator's absolute PATH directories, in order.
func exeCandidates(argv0 string, pathDirs []string) ([]string, error) {
	if strings.Contains(argv0, "/") {
		if !filepath.IsAbs(argv0) {
			return nil, errors.New("a relative path is not resolved; the policy names a bare tool or an absolute path")
		}
		return []string{argv0}, nil
	}
	var out []string
	for _, d := range pathDirs {
		if filepath.IsAbs(d) {
			out = append(out, filepath.Join(d, argv0))
		}
	}
	return out, nil
}

func checkCIExecutable(f *os.File, real, root, wantDigest string) (CIExecutable, error) {
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Mode()&0o111 == 0 {
		return CIExecutable{}, errors.New("not a regular executable file")
	}
	if rel, err := filepath.Rel(root, real); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return CIExecutable{}, errors.New("the executable is outside the toolchain root")
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return CIExecutable{}, errors.New("the executable is writable by group or other")
	}
	if !ownedByTrusted(fi) {
		return CIExecutable{}, errors.New("the executable is owned by neither root nor the daemon's account")
	}
	if err := noWritableAncestor(real, root); err != nil {
		return CIExecutable{}, err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return CIExecutable{}, err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return CIExecutable{}, err
	}
	if wantDigest != "" && !strings.EqualFold(strings.TrimPrefix(wantDigest, "sha256:"), sum) {
		return CIExecutable{}, errors.New("the executable's digest differs from the one the policy pins")
	}
	return CIExecutable{Path: real, SHA256: sum}, nil
}

// noWritableAncestor refuses a path with a directory, from its own up to
// root, that group or other can write: that directory's owner of write
// access can rename another file over the executable.
func noWritableAncestor(real, root string) error {
	for d := filepath.Dir(real); ; d = filepath.Dir(d) {
		di, err := os.Stat(d)
		if err != nil || di.Mode().Perm()&0o022 != 0 || !ownedByTrusted(di) {
			return fmt.Errorf("%s is writable by group or other, or owned by neither root nor the daemon's account, so the executable could be replaced", d)
		}
		if d == root || d == filepath.Dir(d) {
			return nil
		}
	}
}
