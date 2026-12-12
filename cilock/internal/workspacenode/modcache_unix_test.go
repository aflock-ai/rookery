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

package workspacenode

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// The request the fill reads is the fill's group's whatever cilockd's umask.
func TestModCacheRequestIsGroupReadable(t *testing.T) {
	old := syscall.Umask(0o077)
	t.Cleanup(func() { syscall.Umask(old) })
	repo, sha := commitApp(t, map[string]string{"go.mod": "module example.com/app\n"})
	m, _ := fillFor(t, repo, filepath.Join(t.TempDir(), "c"), "/nonexistent/go", "off", "off")
	m.Run = func(context.Context) error {
		fi, err := os.Stat(m.Request)
		if err != nil || fi.Mode().Perm() != 0o640 {
			t.Errorf("the request is %v %v, want 0640", fi, err)
		}
		return errors.New("stop here")
	}
	_, _, _ = m.Fill(context.Background(), sha)
}
