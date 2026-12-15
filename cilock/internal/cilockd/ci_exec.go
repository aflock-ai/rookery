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

// CIToolFile is one observation of the file a command name resolved to: its
// absolute path after symlinks and the digest of its bytes. SHA256 is empty
// when the file could not be hashed: this account may execute a file it may
// not read, and a file over maxHashBytes is not read.
type CIToolFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// CIExecutable records argv[0] as two observations of its name: the file it
// resolved to before the run and the file it resolved to once the run ended
// (nil when it resolved to nothing then). Neither is the bytes the kernel
// executed: a swap put back between the two is not seen, and only binding
// the execution to the hashed descriptor would show it (#25463). Changed is
// false only when both name the same file with the same known digest. It is
// a record, not a check: who owns the file or could replace it refuses
// nothing (D-A8), since the agent chose it and could run it in its own shell.
type CIExecutable struct {
	Before  *CIToolFile `json:"before"`
	After   *CIToolFile `json:"after"`
	Changed bool        `json:"changed_during_run"`
}

// maxHashBytes bounds the bytes hashed for one observation, so a huge or
// sparse file delays neither the start of a run nor its result.
var maxHashBytes int64 = 256 << 20

// ResolveCIExecutable finds argv0 the way the run will, never the way the
// caller's shell would: a bare name in pathDirs (the run's PATH, absolute
// entries only, in order), a name with a slash as an absolute path or one
// under workdir. The name is joined without cleaning, so a `..` after a
// symlink leaves the symlink's target as the kernel does. Like execvp it
// passes over a candidate that is missing, not a regular file, or that this
// account may not execute, and stops at the first it may: that one is
// recorded, with no digest when it cannot be read. The digest is taken from
// the descriptor the file was opened as, without blocking on a FIFO.
func ResolveCIExecutable(argv0, workdir string, pathDirs []string) (CIToolFile, error) {
	if argv0 == "" || strings.ContainsRune(argv0, 0) {
		return CIToolFile{}, errors.New("empty or malformed executable name")
	}
	for _, c := range exeCandidates(argv0, workdir, pathDirs) {
		real, err := filepath.EvalSymlinks(c)
		if err != nil {
			continue
		}
		li, err := os.Lstat(real)
		if err != nil || !li.Mode().IsRegular() || !canExecute(real) {
			continue // a device is never opened
		}
		return CIToolFile{Path: real, SHA256: digestOf(real, li)}, nil
	}
	return CIToolFile{}, errors.New("no executable by that name on the operator's PATH")
}

// exeCandidates is the paths argv0 could name: itself when absolute, under
// workdir when it holds a slash, or under each absolute PATH directory.
func exeCandidates(argv0, workdir string, pathDirs []string) []string {
	if filepath.IsAbs(argv0) {
		return []string{argv0}
	}
	if strings.Contains(argv0, "/") {
		if !filepath.IsAbs(workdir) {
			return nil
		}
		return []string{workdir + string(filepath.Separator) + argv0}
	}
	var out []string
	for _, d := range pathDirs {
		if filepath.IsAbs(d) {
			out = append(out, d+string(filepath.Separator)+argv0)
		}
	}
	return out
}

// digestOf is the SHA-256 of the file at p, the one Lstat saw as seen, or "" when
// it cannot be opened, is no longer that file, or is over maxHashBytes.
func digestOf(p string, seen os.FileInfo) string {
	f, err := openNoBlock(p)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !os.SameFile(fi, seen) || fi.Size() > maxHashBytes {
		return ""
	}
	h := sha256.New()
	if n, err := io.CopyN(h, f, maxHashBytes+1); (err != nil && !errors.Is(err, io.EOF)) || n > maxHashBytes {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}
