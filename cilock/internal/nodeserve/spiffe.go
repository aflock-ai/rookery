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

package nodeserve

import (
	"context"
	"errors"
	"runtime"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/cilock/internal/nodeleaf"
)

// EnvNodeSPIFFE, set to "1", makes the node sign its launch receipts under its
// node SPIFFE leaf and refuse a launch it holds none for (node-identity). It is
// off unless set: the platform's exchange sits behind a per-tenant flag that
// ships off (judge-api node.spiffe_exchange.enabled), and a node that required
// a leaf before a tenant has the flag would launch nothing
// (docs/design/planned/alps2-node-spiffe.md 3.3, 4).
const EnvNodeSPIFFE = "CILOCK_NODE_SPIFFE"

// SPIFFEWiring answers what a Build with src wires: the receipt signer that
// carries the leaf, and the check that refuses a launch before its unit starts.
// Both are nil when the node does not use node SPIFFE, so it launches exactly
// as it did before. Set with no source, or on a node that is not Linux, is
// refused: a node told to require a leaf never reads a missing source as "off",
// and only a Linux TPM node has a node ID (a Mac registers with no EK).
func SPIFFEWiring(getenv func(string) string, src *nodeleaf.Source) (leaf func(context.Context) (cryptoutil.Signer, error), identity func(context.Context) error, err error) {
	return spiffeWiring(runtime.GOOS, getenv, src)
}

func spiffeWiring(goos string, getenv func(string) string, src *nodeleaf.Source) (leaf func(context.Context) (cryptoutil.Signer, error), identity func(context.Context) error, err error) {
	if getenv(EnvNodeSPIFFE) != "1" {
		return nil, nil, nil
	}
	if goos != "linux" {
		return nil, nil, errors.New(EnvNodeSPIFFE + "=1 needs a Linux TPM node; this node has no node ID")
	}
	if src == nil {
		return nil, nil, errors.New(EnvNodeSPIFFE + "=1 but the node has no node leaf source")
	}
	return src.Leaf, func(ctx context.Context) error {
		_, err := src.Leaf(ctx)
		return err
	}, nil
}
