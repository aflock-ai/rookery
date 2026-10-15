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

package ebpf

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// When the capture pool refuses a descriptor (CapturedIsOpened: the fd number
// now holds another file, or the filesystem cannot prove it does not), the
// hasher fell back to HashOpenatEvent, which reopened /proc/<pid>/fd/<fd>
// through hashViaProcFD with no identity check. On a reused fd that hashed the
// OTHER file and signed it under ev.Path, so the refusal was bypassed whenever
// fanotify was off. Found by the overlayfs design lane and reproduced on
// mint-x86-2 (6.8, ext4): ev{Path: a.h, FD: <an fd holding b.h>} gave
// status=stable and digest=sha256(b.h).
//
// The property, for every way the event can fail to identify the descriptor:
// the reopened fd's content is never the digest recorded under ev.Path. The
// path fallback is allowed, and it hashes the path's own file.
func TestNoRefusedCaptureIsHashedThroughAReopenedFd(t *testing.T) {
	digestOf := func(b []byte) cryptoutil.DigestSet {
		t.Helper()
		ds, err := cryptoutil.CalculateDigestSetFromBytes(b, hashFuncs(t))
		if err != nil {
			t.Fatal(err)
		}
		return ds
	}
	for _, c := range []struct {
		name     string
		identity func(ev *OpenatEvent)
		removeA  bool
	}{
		{"the fd now holds another file", func(*OpenatEvent) {}, false},
		{"the record carries no identity", func(ev *OpenatEvent) { ev.Ino, ev.Mode, ev.Dev, ev.Gen = 0, 0, 0, 0 }, false},
		{"the inode generation differs (recycled inode)", func(ev *OpenatEvent) { ev.Gen++ }, false},
		{"the path is gone as well", func(*OpenatEvent) {}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			a, b := filepath.Join(dir, "a.h"), filepath.Join(dir, "b.h")
			aBytes, bBytes := []byte("int a = 1;\n"), []byte("int b = 2;\n")
			if err := os.WriteFile(a, aBytes, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(b, bBytes, 0o644); err != nil {
				t.Fatal(err)
			}
			ev := openedAs(t, a)
			c.identity(ev)
			if c.removeA {
				if err := os.Remove(a); err != nil {
					t.Fatal(err)
				}
			}
			fb, err := os.Open(b) // the fd number the tracee reused for b.h
			if err != nil {
				t.Fatal(err)
			}
			defer fb.Close()
			ev.PID, ev.FD = uint32(os.Getpid()), int32(fb.Fd()) //nolint:gosec // a small descriptor in this process

			res := HashOpenatEvent(ev, hashFuncs(t))
			if reflect.DeepEqual(res.Digest, digestOf(bBytes)) {
				t.Fatalf("b.h's content was hashed through the reopened fd and recorded under %s (status %s)", ev.Path, res.Status)
			}
			if c.removeA {
				if res.Digest != nil {
					t.Errorf("a.h is gone and the fd is not its file, yet a digest was recorded: status %s", res.Status)
				}
				return
			}
			if res.Status == TOCTOUStable && !reflect.DeepEqual(res.Digest, digestOf(aBytes)) {
				t.Errorf("stable result under %s carries a digest that is not a.h's own", ev.Path)
			}
		})
	}
}

// The identity check does not cost the reopen where the descriptor IS the
// file: an event that identifies the fd's file still hashes through it,
// even after the path is gone (the reason the reopen exists).
func TestReopenedFdThatIsTheOpenedFileIsStillHashed(t *testing.T) {
	p := filepath.Join(t.TempDir(), "cc.s")
	content := []byte("unlinked temp the tracee still holds\n")
	if err := os.WriteFile(p, content, 0o644); err != nil {
		t.Fatal(err)
	}
	ev := openedAs(t, p)
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	ev.PID, ev.FD = uint32(os.Getpid()), int32(f.Fd()) //nolint:gosec // a small descriptor in this process
	res := HashOpenatEvent(ev, hashFuncs(t))
	want, err := cryptoutil.CalculateDigestSetFromBytes(content, hashFuncs(t))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(res.Digest, want) {
		t.Errorf("the reopened fd is the opened file but was not hashed through: status %s (%s)", res.Status, res.Reason)
	}
}
