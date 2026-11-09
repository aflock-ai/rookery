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

package commandrun

import (
	"fmt"
	"strings"
	"testing"
)

// esF is a regular file at path with vnode ino on dev 1.
func esF(path string, ino int) string {
	return fmt.Sprintf(`{"path":%q,"stat":{"st_dev":1,"st_ino":%d,"st_mode":33188}}`, path, ino)
}

// esGoneReads applies the events as the root, hashes every read as gone, and
// returns each unhashed open's reason by path.
func esGoneReads(t *testing.T, events ...string) map[string]string {
	t.Helper()
	s := esLaunched()
	for _, e := range events {
		s.apply(esLine(t, esToken{100, 6}, e))
	}
	for _, j := range s.takeJobs() {
		if j.kind == esHashRead {
			s.recordHash(j, esHashResult{Status: esHashMissing, Reason: "file removed before hash"})
		}
	}
	recs, _ := s.build()
	out := map[string]string{}
	for _, r := range recs {
		for _, u := range r.UnhashedOpens {
			out[u.Path] = u.Reason
		}
	}
	return out
}

// Go's temp files and cgo's intermediates are created, written, read and
// removed by the build before a hasher reaches them (measured: up to 1,288
// such reads in one go build -a). A read of a vnode the tree created and was
// seen writing before the read is build-written. Every other order, or a
// file the build did not create, stays an unhashed read.
func TestESGoneReadsBuildWritten(t *testing.T) {
	got := esGoneReads(t,
		// born, written, read: credited
		`"create":{"destination_type":0,"destination":{"existing_file":`+esF("/tmp/b001/_pkg_.a", 7)+`}}`,
		`"write":{"target":`+esF("/tmp/b001/_pkg_.a", 7)+`}`,
		`"open":{"fflag":1,"file":`+esF("/tmp/b001/_pkg_.a", 7)+`}`,
		// written through a modified close, then read: credited
		`"create":{"destination_type":0,"destination":{"existing_file":`+esF("/tmp/x.o", 8)+`}}`,
		`"close":{"modified":true,"target":`+esF("/tmp/x.o", 8)+`}`,
		`"open":{"fflag":1,"file":`+esF("/tmp/x.o", 8)+`}`,
		// pre-existing file the build wrote: its older bytes may be read
		`"write":{"target":`+esF("/cache/state", 9)+`}`,
		`"open":{"fflag":1,"file":`+esF("/cache/state", 9)+`}`,
		// born, read before any write
		`"create":{"destination_type":0,"destination":{"existing_file":`+esF("/tmp/early", 10)+`}}`,
		`"open":{"fflag":1,"file":`+esF("/tmp/early", 10)+`}`,
		`"write":{"target":`+esF("/tmp/early", 10)+`}`,
		// born and opened read-write, never written: intent is not a write
		`"create":{"destination_type":0,"destination":{"existing_file":`+esF("/tmp/rdwr", 11)+`}}`,
		`"open":{"fflag":3,"file":`+esF("/tmp/rdwr", 11)+`}`,
		// a module source the build only read
		`"open":{"fflag":1,"file":`+esF("/mod/uuid@v1.6.0/hash.go", 12)+`}`,
	)
	for path, credited := range map[string]bool{
		"/tmp/b001/_pkg_.a": true, "/tmp/x.o": true,
		"/cache/state": false, "/tmp/early": false, "/tmp/rdwr": false, "/mod/uuid@v1.6.0/hash.go": false,
	} {
		reason, ok := got[path]
		if !ok {
			t.Errorf("%s: no unhashed open recorded", path)
			continue
		}
		if strings.HasPrefix(reason, reasonBuildWritten+": ") != credited {
			t.Errorf("%s: reason %q, want build-written %v", path, reason, credited)
		}
	}
	// countUnhashedOpens keeps the credited two out of opens-unhashed.
	recs := make([]ProcessInfo, 0, len(got))
	for path, reason := range got {
		recs = append(recs, ProcessInfo{UnhashedOpens: []UnhashedOpen{{Path: path, Reason: reason}}})
	}
	if total, _, built := countUnhashedOpens(recs); total != 4 || built != 2 {
		t.Errorf("countUnhashedOpens = %d unhashed, %d build-written; want 4 and 2", total, built)
	}
}

// The credit names the vnode, not the path: a new file at a path the build
// wrote earlier under another inode is not the build's.
func TestESGoneReadCreditIsByVnode(t *testing.T) {
	got := esGoneReads(t,
		`"create":{"destination_type":0,"destination":{"existing_file":`+esF("/tmp/swap", 20)+`}}`,
		`"write":{"target":`+esF("/tmp/swap", 20)+`}`,
		`"open":{"fflag":1,"file":`+esF("/tmp/swap", 21)+`}`,
	)
	if strings.HasPrefix(got["/tmp/swap"], reasonBuildWritten) {
		t.Fatalf("reason %q: a read of another inode at the path was credited", got["/tmp/swap"])
	}
}

// exchangedata swaps contents: what each file holds afterwards came from the
// other one, so neither read is credited, even when the build created and
// wrote one of them before the swap (Codex on #18415).
func TestESGoneReadAfterExchangedataIsNotCredited(t *testing.T) {
	got := esGoneReads(t,
		`"create":{"destination_type":0,"destination":{"existing_file":`+esF("/tmp/a", 30)+`}}`,
		`"write":{"target":`+esF("/tmp/a", 30)+`}`,
		`"exchangedata":{"file1":`+esF("/tmp/a", 30)+`,"file2":`+esF("/src/b", 31)+`}`,
	)
	for _, path := range []string{"/tmp/a", "/src/b"} {
		reason, ok := got[path]
		if !ok {
			t.Errorf("%s: no unhashed open recorded", path)
			continue
		}
		if strings.HasPrefix(reason, reasonBuildWritten) {
			t.Errorf("%s: reason %q: bytes exchangedata swapped in were credited as the build's", path, reason)
		}
	}
}
