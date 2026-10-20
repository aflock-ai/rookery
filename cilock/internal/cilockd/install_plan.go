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

// Install and uninstall as data, shared by every OS's plan (macos.md §3.2;
// cilock-d-ux.md §8, U3 and U4). A plan is a pure function of its inputs, so
// `--dry-run` prints exactly the steps an install executes (cilock-d.md §8.2,
// D2) and a test can hold the two equal. No build tag: plans are tested on
// every host; only executing one needs its OS and root.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// CodeInstallUnsafePath is every refusal for a path install would write as
// root that a non-root account could have redirected (catalogued).
const CodeInstallUnsafePath = "daemon-install-unsafe-path"

// Step is one install action. Exactly one field is set.
//
//   - Argv runs as given, never through a shell.
//   - Write replaces Path whole, owned by root.
//   - SafeDir checks that the directory and every ancestor is a root-owned
//     directory no group or other can write, so nobody but root can swap an
//     entry under it (cilock-d.md §3.3).
//   - Dir and File create or adopt one directory or regular file and set its
//     owner and mode through a descriptor opened without following a link
//     (ApplyNode). Root never runs mkdir, chown, chmod or touch by path on
//     an entry another account could have planted (the #13856 findings).
type Step struct {
	Argv    []string `json:"argv,omitempty"`
	Write   *Write   `json:"write,omitempty"`
	SafeDir string   `json:"safe_dir,omitempty"`
	Dir     *Node    `json:"dir,omitempty"`
	File    *Node    `json:"file,omitempty"`
}

// Write is a file the plan creates, owned by root at Mode.
type Write struct {
	Path    string `json:"path"`
	Mode    uint32 `json:"mode"`
	Content []byte `json:"-"`
}

// Node is a directory or regular file at Path with Owner ("user:group", by
// name or number) and Mode (permission bits only).
type Node struct {
	Path  string `json:"path"`
	Owner string `json:"owner"`
	Mode  uint32 `json:"mode"`
}

// String is the --dry-run line for a step. A write names its digest, not its
// bytes, so the line is stable and still binds the content.
func (s Step) String() string {
	switch {
	case s.SafeDir != "":
		return "check " + s.SafeDir + " and every ancestor: root-owned directory, not group- or other-writable"
	case s.Write != nil:
		sum := sha256.Sum256(s.Write.Content)
		return fmt.Sprintf("write %s mode %04o owner root sha256 %s (%d bytes)",
			s.Write.Path, s.Write.Mode, hex.EncodeToString(sum[:]), len(s.Write.Content))
	case s.Dir != nil:
		return fmt.Sprintf("directory %s mode %04o owner %s (never through a link)", s.Dir.Path, s.Dir.Mode, s.Dir.Owner)
	case s.File != nil:
		return fmt.Sprintf("file %s mode %04o owner %s (never through a link or a second name)", s.File.Path, s.File.Mode, s.File.Owner)
	}
	return strings.Join(s.Argv, " ")
}

func unsafePath(path, why string) error {
	return &RefusalError{newRefusal(CodeInstallUnsafePath, "install", ActorOperator,
		path+" "+why+"; install refuses rather than act on it as root. Remove it and rerun the install",
		map[string]string{"path": path})}
}
