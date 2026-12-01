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

//go:build linux

// jade:ring local

package nodeshim

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/testhome"
	"github.com/stretchr/testify/require"
)

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// agentFile is an ELF agent: a copy of true(1).
func agentFile(t *testing.T) (string, string) {
	t.Helper()
	p := filepath.Join(testhome.OwnedDir(t), "agent")
	body, err := os.ReadFile("/bin/true")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(p, body, 0o700))
	return p, sum(body)
}

var agentUID = uint32(os.Getuid()) // #nosec G115 -- a uid fits

func TestMeasureHashesAnELFThroughItsDescriptor(t *testing.T) {
	agent, want := agentFile(t)
	link := filepath.Join(testhome.OwnedDir(t), "link")
	require.NoError(t, os.Symlink(agent, link))
	for _, p := range []string{agent, link} {
		m, err := measure(p, agentUID)
		require.NoError(t, err, p)
		require.Equal(t, want, m.sum, p)
		require.NoError(t, m.unchanged(), p)
		_ = m.f.Close()
	}
}

func TestMeasureRefusesWhatItCannotBindOrTrust(t *testing.T) {
	agent, _ := agentFile(t)
	b, err := os.ReadFile(agent)
	require.NoError(t, err)
	dir := testhome.OwnedDir(t)
	put := func(name string, body []byte, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, body, 0o700))
		require.NoError(t, os.Chmod(p, mode))
		return p
	}
	fifo := filepath.Join(dir, "fifo")
	require.NoError(t, syscall.Mkfifo(fifo, 0o700))
	fifoLink := filepath.Join(dir, "fifo-link")
	require.NoError(t, os.Symlink(fifo, fifoLink))
	open := filepath.Join(dir, "open")
	require.NoError(t, os.Mkdir(open, 0o700))
	require.NoError(t, os.Chmod(open, 0o777))
	for name, p := range map[string]string{
		"script":         put("script", []byte("#!/bin/sh\necho hi\n"), 0o700),
		"not executable": put("plain", b, 0o600),
		"group-writable": put("gw", b, 0o770),
		"in a dir anyone can write": func() string {
			p := filepath.Join(open, "agent")
			require.NoError(t, os.WriteFile(p, b, 0o700))
			return p
		}(),
		"fifo":            fifo,
		"symlink to fifo": fifoLink,
		"char device":     "/dev/null",
		"directory":       dir,
		"missing":         agent + ".gone",
	} {
		start := time.Now()
		_, err := measure(p, agentUID)
		require.Error(t, err, name)
		require.Less(t, time.Since(start), 2*time.Second, "%s: refused without blocking", name)
	}
	if os.Getuid() != 0 {
		_, err := measure(agent, agentUID+1)
		require.Error(t, err, "owned by neither root nor the agent")
	}
}

// Any change to the agent after it was measured is caught: an in-place
// write, a rename aside and back (same dev and ino, new ctime), a write
// whose mtime is reset, or a different file at the path.
func TestUnchangedCatchesEveryChangeAfterMeasure(t *testing.T) {
	write := func(p string) {
		f, err := os.OpenFile(p, os.O_WRONLY, 0)
		require.NoError(t, err)
		_, err = f.WriteAt([]byte{0}, 100)
		require.NoError(t, err)
		require.NoError(t, f.Close())
	}
	for name, change := range map[string]func(p string){
		"in-place write": write,
		"rename aside and back": func(p string) {
			require.NoError(t, os.Rename(p, p+".aside"))
			require.NoError(t, os.Rename(p+".aside", p))
		},
		"mtime reset": func(p string) {
			fi, err := os.Stat(p)
			require.NoError(t, err)
			write(p)
			require.NoError(t, os.Chtimes(p, fi.ModTime(), fi.ModTime()))
		},
		"replaced": func(p string) {
			b, err := os.ReadFile(p)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(p+".new", b, 0o700))
			require.NoError(t, os.Rename(p+".new", p))
		},
	} {
		agent, _ := agentFile(t)
		m, err := measure(agent, agentUID)
		require.NoError(t, err, name)
		time.Sleep(20 * time.Millisecond) // past the filesystem's timestamp granularity
		change(agent)
		require.ErrorContains(t, m.unchanged(), "measured", name)
		_ = m.f.Close()
	}
}

func TestEnvNamesDigestIgnoresValuesAndOrder(t *testing.T) {
	a := EnvNamesDigest([]string{"B=1", "A=2"})
	require.Equal(t, a, EnvNamesDigest([]string{"A=x", "B=y"}))
	require.NotEqual(t, a, EnvNamesDigest([]string{"A=x", "B=y", "C=z"}))
	require.False(t, strings.Contains(a, "="))
	require.Equal(t, []string{"A=1", "XA=3"}, without([]string{"A=1", "X=2", "XA=3", "X=4"}, "X"))
}

// sumSelf hashes the running binary, whatever path launched it.
func TestSumSelfIsTheRunningImage(t *testing.T) {
	self, err := os.Executable()
	require.NoError(t, err)
	b, err := os.ReadFile(self)
	require.NoError(t, err)
	got, err := sumSelf("/proc/self/exe")
	require.NoError(t, err)
	require.Equal(t, sum(b), got)
}
