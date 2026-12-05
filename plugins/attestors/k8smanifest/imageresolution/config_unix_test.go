// jade:ring local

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

package imageresolution

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The Docker config is read only when it is a regular file of bounded size: a
// workspace-configurable path that names a FIFO or a huge file must not stall
// or exhaust cilock at startup. Either is no logins.
func TestLoadDockerConfigReadsOnlyABoundedRegularFile(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo.json")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan dockerConfig, 1)
	go func() { done <- loadDockerConfig(fifo) }()
	select {
	case c := <-done:
		if len(c.Auths) != 0 {
			t.Fatalf("a FIFO gave logins: %+v", c)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reading a FIFO config blocked")
	}
	big := filepath.Join(dir, "big.json")
	body := `{"auths":{"a.example":{"username":"u","password":"p"}},"pad":"` + strings.Repeat("x", maxDockerConfigSize) + `"}`
	if err := os.WriteFile(big, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if c := loadDockerConfig(big); len(c.Auths) != 0 {
		t.Fatalf("an oversize config gave logins: %+v", c)
	}
}

// A measured product replaced by a FIFO is recorded unread, never opened in a way that blocks: collection runs
// before the resolution deadline starts, so a blocked open would stall the whole run.
func TestAProductReplacedByAFIFOIsUnreadAndDoesNotBlock(t *testing.T) {
	dir, products := writeProducts(t, map[string][]byte{"PodList.json": podList(t, "reg.example/team/app@sha256:"+strings.Repeat("a", 64))})
	path := filepath.Join(dir, "PodList.json")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	type result struct {
		content []byte
		reason  string
	}
	done := make(chan result, 1)
	go func() {
		c, r := readMeasured(path, products["PodList.json"])
		done <- result{c, r}
	}()
	select {
	case got := <-done:
		if got.reason != UnreadUnreadable || got.content != nil {
			t.Fatalf("a FIFO product read as %q (%d bytes), want %q", got.reason, len(got.content), UnreadUnreadable)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reading a FIFO product blocked")
	}
}
