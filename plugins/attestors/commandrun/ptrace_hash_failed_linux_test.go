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

package commandrun

import (
	"errors"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// The out-of-band fuzzer on the kernel matrix (run 43549230357): a build
// that reads an outside process's file mapping through /proc/<pid>/mem left
// a ptrace trace with no digest and no gap. The open was recorded, its hash
// failed (EIO at offset 0) and finishOpen kept a nil digest silently. A read
// open of a regular file that ends with no digest must be an unhashed open,
// which opens-unhashed counts.
func TestPtraceHashFailedReadIsUnhashed(t *testing.T) {
	newCtx := func() (*ptraceContext, *ProcessInfo) {
		p := &ptraceContext{processes: map[int]*ProcessInfo{}, threadGroup: map[int]int{}}
		return p, p.getProcInfo(4242)
	}
	unhashed := func(pi *ProcessInfo, path string) (string, bool) {
		for _, u := range pi.UnhashedOpens {
			if u.Path == path {
				return u.Reason, true
			}
		}
		return "", false
	}
	const f = "/proc/1234/mem"
	eio := errors.New("read /proc/self/fd/9: input/output error")

	p, pi := newCtx()
	p.finishOpen(pi, f, 1, openResult{err: eio, regular: true})
	p.flushHashFailedReads()
	if why, ok := unhashed(pi, f); !ok || !strings.Contains(why, "input/output error") {
		t.Errorf("a regular file whose hash failed: unhashed %q %v, want an unhashed open naming the error", why, ok)
	}
	total, _, _ := countUnhashedOpens([]ProcessInfo{*pi})
	if total != 1 {
		t.Errorf("opens-unhashed count %d, want 1", total)
	}

	// Not a regular file (a directory, a device): no bytes to hash, no gap.
	p, pi = newCtx()
	p.finishOpen(pi, "/dev/null", 1, openResult{err: eio})
	p.flushHashFailedReads()
	if _, ok := unhashed(pi, "/dev/null"); ok {
		t.Error("a non-regular open whose hash failed became an unhashed open")
	}

	// A digest of the same path that stands covers it.
	p, pi = newCtx()
	p.finishOpen(pi, "/w/a", 2, openResult{err: eio, regular: true})
	p.finishOpen(pi, "/w/a", 1, openResult{ok: true, d: cryptoutil.DigestSet{}, regular: true})
	p.flushHashFailedReads()
	if _, ok := unhashed(pi, "/w/a"); ok {
		t.Error("a path with a standing digest also became an unhashed open")
	}
}
