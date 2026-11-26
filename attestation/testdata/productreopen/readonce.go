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

// Fixture for TestProductReopenFinderFlagsTwoOpens: read once, no finding.
// A digest of one path and a read of a different path is not a reopen, nor
// is writing a file and then digesting it.
// testdata is never built.

package productreopen

import (
	"os"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

func readOnce(resolved string, recorded cryptoutil.DigestSet, hashes []cryptoutil.DigestValue) ([]byte, error) {
	b, _, err := attestation.ReadVerifiedProduct(resolved, recorded, hashes)
	return b, err
}

func digestOneOpenAnother(bin, sidecar string, hashes []cryptoutil.DigestValue) error {
	if _, err := cryptoutil.CalculateDigestSetFromFile(bin, hashes); err != nil {
		return err
	}
	_, err := os.ReadFile(sidecar)
	return err
}

func writeThenDigest(report string, hashes []cryptoutil.DigestValue) error {
	f, err := os.OpenFile(report, os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	_, err = cryptoutil.CalculateDigestSetFromFile(report, hashes)
	return err
}
