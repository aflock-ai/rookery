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

//go:build unix

package launchdbox

import (
	"os/exec"
	"runtime"
	"strings"
)

// dirACL is a directory's ACL as `ls -lde` lists it: every line after the
// mode line, "" when it has none. Go has no ACL call without cgo. Off a Mac
// it reads none: a box runs only on darwin, and the tests that run elsewhere
// inject one where they need it.
var dirACL = func(dir string) (string, error) {
	if runtime.GOOS != "darwin" {
		return "", nil
	}
	out, err := exec.Command("/bin/ls", "-lde", "--", dir).Output() // #nosec G204 -- fixed binary, the path is one argument
	if err != nil {
		return "", err
	}
	_, acl, _ := strings.Cut(strings.TrimRight(string(out), "\n"), "\n")
	return acl, nil
}
