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

package attestation

import (
	"bytes"
	"crypto"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

var productReadHashes = []cryptoutil.DigestValue{{Hash: crypto.SHA256}}

func productReadDigest(t *testing.T, data []byte) cryptoutil.DigestSet {
	t.Helper()
	ds, err := cryptoutil.CalculateDigestSetFromBytes(data, productReadHashes)
	if err != nil {
		t.Fatal(err)
	}
	return ds
}

// swappingOpener serves contents[i] on the i-th open (the last one after
// that): a product a concurrent writer rewrites between two opens.
func swappingOpener(contents ...[]byte) (func() (fs.File, error), *int) {
	opens := 0
	return func() (fs.File, error) {
		i := min(opens, len(contents)-1)
		opens++
		return fstest.MapFS{"report.json": {Data: contents[i]}}.Open("report.json")
	}, &opens
}

// A product rewritten after the first open must never yield the rewritten
// bytes under the recorded digest. The hash-then-reopen pattern returned the
// second open's bytes here.
func TestReadVerifiedProductReturnsTheHashedBytes(t *testing.T) {
	recordedBytes := []byte(`{"findings":[{"id":"CVE-1","severity":"CRITICAL"}]}`)
	swapped := []byte(`{"findings":[]}`)
	open, opens := swappingOpener(recordedBytes, swapped)

	got, digest, err := readVerifiedProduct(open, "report.json", productReadDigest(t, recordedBytes), productReadHashes, MaxProductReadBytes)
	if err != nil {
		t.Fatalf("readVerifiedProduct: %v", err)
	}
	if !bytes.Equal(got, recordedBytes) {
		t.Fatalf("returned %q, want the bytes the recorded digest names %q", got, recordedBytes)
	}
	if !digest.Equal(productReadDigest(t, got)) {
		t.Fatal("returned digest does not describe the returned bytes")
	}
	if *opens != 1 {
		t.Fatalf("product opened %d times, want 1", *opens)
	}
}

func TestReadVerifiedProductRefusesChangedProduct(t *testing.T) {
	open, _ := swappingOpener([]byte("rewritten"))
	_, _, err := readVerifiedProduct(open, "report.json", productReadDigest(t, []byte("original")), productReadHashes, MaxProductReadBytes)
	if !errors.Is(err, ErrProductChanged) {
		t.Fatalf("err = %v, want ErrProductChanged", err)
	}
}

func TestReadVerifiedProductRefusesEmptyRecordedDigest(t *testing.T) {
	open, _ := swappingOpener([]byte("data"))
	for _, recorded := range []cryptoutil.DigestSet{nil, {}} {
		_, _, err := readVerifiedProduct(open, "report.json", recorded, productReadHashes, MaxProductReadBytes)
		if !errors.Is(err, ErrProductChanged) {
			t.Fatalf("recorded %v: err = %v, want ErrProductChanged", recorded, err)
		}
	}
}

func TestReadVerifiedProductRefusesOverLimit(t *testing.T) {
	data := []byte("0123456789")
	open, _ := swappingOpener(data)
	_, _, err := readVerifiedProduct(open, "report.json", productReadDigest(t, data), productReadHashes, int64(len(data)-1))
	if !errors.Is(err, ErrProductTooLarge) {
		t.Fatalf("err = %v, want ErrProductTooLarge", err)
	}
	// Exactly at the limit is allowed.
	got, _, err := readVerifiedProduct(open, "report.json", productReadDigest(t, data), productReadHashes, int64(len(data)))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("at limit: got %q, %v", got, err)
	}
}

func TestReadVerifiedProductFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	data := []byte(`{"ok":true}`)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	got, digest, err := ReadVerifiedProduct(path, productReadDigest(t, data), productReadHashes)
	if err != nil || !bytes.Equal(got, data) || !digest.Equal(productReadDigest(t, data)) {
		t.Fatalf("got %q, %v, %v", got, digest, err)
	}

	if _, _, err := ReadVerifiedProduct(filepath.Join(dir, "missing.json"), productReadDigest(t, data), productReadHashes); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing file: err = %v, want fs.ErrNotExist", err)
	}
	if _, _, err := ReadVerifiedProduct(dir, productReadDigest(t, data), productReadHashes); err == nil {
		t.Fatal("directory: want an error, got nil")
	}
}
