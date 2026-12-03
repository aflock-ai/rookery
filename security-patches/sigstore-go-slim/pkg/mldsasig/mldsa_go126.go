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

//go:build !go1.27

package mldsasig

import (
	"crypto"
	"errors"

	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	"github.com/sigstore/sigstore/pkg/signature"
)

// Before Go 1.27 there is no crypto/mldsa and crypto/x509 parses no ML-DSA
// key, so no ML-DSA key reaches verifierFor; a trusted root naming one is
// refused.

// ErrUnavailable: this binary was built without crypto/mldsa.
var ErrUnavailable = errors.New("ML-DSA is unavailable in this binary: it was built with a Go older than 1.27, which has no crypto/mldsa")

func available() bool { return false }

func verifierFor(crypto.PublicKey) (signature.Verifier, bool, error) { return nil, false, nil }

// ParsePublicKey refuses every key: this binary cannot verify ML-DSA.
func ParsePublicKey(protocommon.PublicKeyDetails, []byte) (crypto.PublicKey, error) {
	return nil, ErrUnavailable
}
