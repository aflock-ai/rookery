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

// jade:ring local

package launchdbox

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

// The real ACL, set with chmod +a on the test's own directory (no privilege
// needed): `ls -lde` lists it and the reading refuses it.
func TestReadStartSocketRefusesARealACLGrant(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("chmod +a and ls -le are macOS only")
	}
	dir := boxDir(t)
	sock := filepath.Join(dir, "agent1.start.sock")
	listen(t, sock, 0o600)
	_, err := ReadStartSocket(sock, os.Geteuid())
	require.NoError(t, err, "no ACL yet")
	out, err := exec.Command("/bin/chmod", "+a", "everyone allow add_file,delete_child", dir).CombinedOutput()
	require.NoError(t, err, "chmod +a: %s", out)
	acl, err := dirACL(dir)
	require.NoError(t, err)
	require.Contains(t, acl, "allow add_file,delete_child")
	_, err = ReadStartSocket(sock, os.Geteuid())
	require.Error(t, err)
}
