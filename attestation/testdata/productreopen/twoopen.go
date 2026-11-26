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

// Fixture for TestProductReopenFinderFlagsTwoOpens: the hash-then-reopen
// pattern the report attestors used before attestation.ReadVerifiedProduct.
// testdata is never built.

package productreopen

import (
	"io"
	"os"
	stdos "os"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	cu "github.com/aflock-ai/rookery/attestation/cryptoutil"
)

func hashThenReopen(resolved string, recorded cryptoutil.DigestSet, hashes []cryptoutil.DigestValue) ([]byte, bool) {
	ds, err := cryptoutil.CalculateDigestSetFromFile(resolved, hashes)
	if err != nil || !ds.Equal(recorded) {
		return nil, false
	}
	f, err := os.Open(resolved)
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(f)
	return b, err == nil
}

func hashThenReadFile(path string, hashes []cryptoutil.DigestValue) []byte {
	if _, err := cryptoutil.CalculateDigestSetFromFile(path+".json", hashes); err != nil {
		return nil
	}
	b, _ := os.ReadFile(path + ".json")
	return b
}

func aliasedHashThenReopen(p string, hashes []cu.DigestValue) []byte {
	if _, err := cu.CalculateDigestSetFromFile(p, hashes); err != nil {
		return nil
	}
	b, _ := stdos.ReadFile(p)
	return b
}
