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
	"crypto"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// esHashPath against real files: the identity and content checks compare
// the descriptor with what the event carried.
func TestESHashPath(t *testing.T) {
	hashes := []cryptoutil.DigestValue{{Hash: crypto.SHA256}}
	dir := t.TempDir()
	path := filepath.Join(dir, "a.c")
	if err := os.WriteFile(path, []byte("int main;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	jobFor := func(t *testing.T, p string) esHashJob {
		t.Helper()
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		id, ok := identityFromInfo(fi)
		if !ok {
			t.Fatal("no identity")
		}
		return esHashJob{kind: esHashRead, path: p, dev: int64(id.dev), ino: id.ino, size: id.size, regular: true, //nolint:gosec // G115: dev is a bit pattern
			ctime: time.Unix(id.ctimeSec, id.ctimeNsec)}
	}

	job := jobFor(t, path)
	if res := esHashPath(job, hashes); res.Status != esHashStable || !res.IdentityMatched || !res.ContentChecked || res.ChangedSinceOpen {
		t.Fatalf("unchanged file: %+v", res)
	}
	// Rewritten in place: same inode, different size.
	if err := os.WriteFile(path, []byte("int main(void) { return 0; }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := esHashPath(job, hashes); !res.IdentityMatched || !res.ChangedSinceOpen {
		t.Errorf("rewritten file: %+v, want same inode, changed", res)
	}
	// Replaced: a new inode under the same name.
	job = jobFor(t, path)
	other := filepath.Join(dir, "other")
	if err := os.WriteFile(other, []byte("int main;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(other, path); err != nil {
		t.Fatal(err)
	}
	if res := esHashPath(job, hashes); res.IdentityMatched {
		t.Errorf("replaced file: %+v, want identity mismatched", res)
	}
	if res := esHashPath(esHashJob{path: filepath.Join(dir, "gone")}, hashes); res.Status != esHashMissing {
		t.Errorf("missing file: %+v", res)
	}
	if res := esHashPath(esHashJob{path: dir}, hashes); res.Status != esHashNonRegular {
		t.Errorf("directory: %+v", res)
	}
}
