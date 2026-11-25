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

import "path/filepath"

// stepPath is the one place a path that came from the step's environment or
// flags is placed on the filesystem. A relative path means a path in the step's
// working directory, whatever directory cilock was started from: `cilock run
// --workingdir project` with NIX_PROFILES=./profile means project/profile.
//
// Every such path goes through it before it is opened, linked, resolved or
// hashed: NIX_PROFILES, the profile flag, HOME and XDG paths, NIX_CONF_DIR,
// NIX_USER_CONF_FILES, includes, the flake.lock flag and PATH entries. When the
// path is relative and the working directory is not known, there is no answer
// (ok is false) and the caller records a gap rather than guessing the launch
// directory.
func stepPath(wd, p string) (placed string, ok bool) {
	switch {
	case filepath.IsAbs(p):
		return filepath.Clean(p), true
	case wd == "":
		return p, false
	}
	return filepath.Join(wd, p), true
}
