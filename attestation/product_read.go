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
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// MaxProductReadBytes bounds how much of one product ReadVerifiedProduct
// holds in memory. Report attestors embed the whole report in the predicate,
// so a product past this size could not be signed anyway.
const MaxProductReadBytes int64 = 1 << 30

// ErrProductChanged is returned when a product's bytes no longer match the
// digest the product attestor recorded for it.
var ErrProductChanged = errors.New("product changed after the product attestor recorded it")

// ErrProductTooLarge is returned when a product is larger than
// MaxProductReadBytes.
var ErrProductTooLarge = errors.New("product larger than the read limit")

// ReadVerifiedProduct reads the product at path once, digests exactly the
// bytes it read, and returns them only if that digest equals recorded, the
// digest the product attestor signed for the product. It also returns the
// digest it computed.
//
// An attestor that re-digests a product and then opens it again to read it
// signs bytes nobody hashed: a writer can swap the content between the two
// opens. Here the returned bytes are the hashed bytes. A read failure, a
// non-regular file, a product over MaxProductReadBytes, or a digest mismatch
// (including an empty recorded digest, which binds nothing) is an error.
func ReadVerifiedProduct(path string, recorded cryptoutil.DigestSet, hashes []cryptoutil.DigestValue) ([]byte, cryptoutil.DigestSet, error) {
	return readVerifiedProduct(func() (fs.File, error) {
		return os.Open(path) //nolint:gosec // G304: path comes from the attestation context products
	}, path, recorded, hashes, MaxProductReadBytes)
}

// readVerifiedProduct is ReadVerifiedProduct over an opener, so a test can
// hand it a product whose content differs on every open.
func readVerifiedProduct(open func() (fs.File, error), name string, recorded cryptoutil.DigestSet, hashes []cryptoutil.DigestValue, limit int64) ([]byte, cryptoutil.DigestSet, error) {
	f, err := open()
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%s is not a regular file", name)
	}
	// A product already over the limit is refused before any of it is
	// buffered; the LimitReader below still catches one that grows.
	if info.Size() > limit {
		return nil, nil, fmt.Errorf("%s: %w (%d bytes)", name, ErrProductTooLarge, limit)
	}

	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, nil, fmt.Errorf("read %s: %w", name, err)
	}
	if int64(len(data)) > limit {
		return nil, nil, fmt.Errorf("%s: %w (%d bytes)", name, ErrProductTooLarge, limit)
	}

	digest, err := cryptoutil.CalculateDigestSetFromBytes(data, hashes)
	if err != nil {
		return nil, nil, fmt.Errorf("digest %s: %w", name, err)
	}
	if !digest.Equal(recorded) {
		return nil, nil, fmt.Errorf("%s: %w", name, ErrProductChanged)
	}
	return data, digest, nil
}
