// jade:ring local
// Copyright 2026 The Rookery Contributors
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

package readset

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

// record runs cmd under the recorder, skipping where seccomp notify is unavailable.
func record(t *testing.T, cmd *exec.Cmd) (ReadSet, error) {
	t.Helper()
	var r SeccompNotify
	if err := r.Start(cmd); err != nil {
		if errors.Is(err, ErrUnavailable) {
			t.Skipf("seccomp user notification unavailable: %v", err)
		}
		t.Fatalf("Start: %v", err)
	}
	return r.Wait()
}

func TestSeccompNotifyReadSetIsCacheKeyGrade(t *testing.T) {
	dir := t.TempDir()
	in, out := dir+"/in.txt", dir+"/out.txt"
	if err := os.WriteFile(in, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	rs, err := record(t, exec.Command("sh", "-c", "cat "+in+" > "+out+"; test -e "+dir+"/missing"))
	if err != nil && !strings.Contains(err.Error(), "exit status 1") {
		t.Fatalf("Wait: %v", err)
	}
	if rs.Recorder != RecorderSeccompNotify || rs.Trust != TrustCacheKey {
		t.Fatalf("recorder %q trust %q", rs.Recorder, rs.Trust)
	}
	if !slices.Contains(rs.Reads, in) || !slices.Contains(rs.Writes, out) {
		t.Fatalf("missing the read or the write: %+v", rs)
	}
	if !slices.ContainsFunc(rs.Probes, func(p Probe) bool { return p.Path == dir+"/missing" }) {
		t.Fatalf("the probe of a missing path was not recorded: %+v", rs.Probes)
	}
	if !slices.ContainsFunc(rs.Gaps, func(g Gap) bool { return g.Kind == GapNotSecurityGrade }) {
		t.Fatalf("no %s gap: %+v", GapNotSecurityGrade, rs.Gaps)
	}
}

func TestWaitBeforeStartIsAnError(t *testing.T) {
	var r SeccompNotify
	if _, err := r.Wait(); err == nil {
		t.Fatal("Wait with no Start succeeded")
	}
}

// Where a listener already exists (the ring runner's, or this test's own),
// seccomp refuses a second with EBUSY: the recorder must say unavailable, and a
// caller that falls back must get a command that still runs. Run the recording
// test inside a session so the second install is the one that fails.
func TestNestedStartIsUnavailableNotAHang(t *testing.T) {
	inner := exec.Command(os.Args[0], "-test.run=^TestSeccompNotifyReadSetIsCacheKeyGrade$", "-test.v")
	var out bytes.Buffer
	inner.Stdout = &out
	var outer SeccompNotify
	if err := outer.Start(inner); err != nil {
		if errors.Is(err, ErrUnavailable) {
			t.Skipf("seccomp user notification unavailable: %v", err)
		}
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := outer.Wait(); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("inner test failed: %v\n%s", err, &out)
		}
		if !strings.Contains(out.String(), "--- SKIP: TestSeccompNotifyReadSetIsCacheKeyGrade") {
			t.Fatalf("the nested recording should skip, got:\n%s", &out)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the nested recording hung")
	}
}
