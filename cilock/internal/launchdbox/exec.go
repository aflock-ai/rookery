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
	"fmt"
	"os"
	"path/filepath"
)

// aclFileChanges are the ACL permissions that let an account change a
// file's bytes, remove it, or take its control.
var aclFileChanges = []string{"write", "append", "delete", "writesecurity", "chown"}

// TrustedExecutable refuses path unless no account but root or one of
// owners can change what it names: the darwin shim measures the agent and
// then execs it by path, because a Mac has no fexecve (execve of /dev/fd/N
// is EACCES, measured on macOS 14.8.9, macos-es-observer.md section 13.3).
// Every directory to it passes the start socket's walk with owners trusted
// as root is; the file itself is a regular file, not a symlink, owned by
// root or one of owners, writable by its owner alone, with no ACL allow
// entry that lets another account write, delete or re-own it. So the agent
// uid cannot swap it between the measure and the exec; root always can.
func TrustedExecutable(path string, owners ...int) error {
	if err := canonical(path); err != nil {
		return fmt.Errorf("agent executable: %w", err)
	}
	if err := ownedChain(filepath.Dir(path), owners); err != nil {
		return fmt.Errorf("agent executable %s: %w", path, err)
	}
	fi, err := os.Lstat(path)
	st, ok := statOf(fi)
	switch {
	case err != nil:
		return fmt.Errorf("agent executable: %w", err)
	case !fi.Mode().IsRegular():
		return fmt.Errorf("agent executable %s is a %v, not a regular file", path, fi.Mode().Type())
	case !ok || !trusted(st.Uid, owners):
		return fmt.Errorf("agent executable %s is owned by uid %d, not root or the node", path, st.Uid)
	case fi.Mode().Perm()&0o022 != 0:
		return fmt.Errorf("agent executable %s mode %v: want it writable by its owner alone", path, fi.Mode())
	}
	acl, err := dirACL(path)
	if err != nil {
		return fmt.Errorf("agent executable %s: reading its ACL: %w", path, err)
	}
	if grant := aclGrant(acl, aclFileChanges); grant != "" {
		return fmt.Errorf("agent executable %s has an ACL entry that lets another account change it: %s", path, grant)
	}
	return nil
}
