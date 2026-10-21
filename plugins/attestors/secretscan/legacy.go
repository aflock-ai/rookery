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

package secretscan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/invopop/jsonschema"
)

const (
	legacyV01Name = "secretscan-v0.1"

	// LegacyV01Type is the predicate type this attestor emitted before
	// cred-leak/v0.2 (#14387). Every v0.1 envelope already in Archivista keeps
	// it forever, so verifiers decode it here. The verifier reads its witness.dev
	// spelling and cred-leak/v0.1 as the same type (attestation/legacy.go).
	LegacyV01Type = "https://aflock.ai/attestations/secretscan/v0.1"
)

var errLegacyDecodeOnly = errors.New("secretscan v0.1 is verify-only: new scans produce " + Type)

func init() {
	attestation.RegisterAttestation(legacyV01Name, LegacyV01Type, RunType,
		func() attestation.Attestor { return &LegacyV01Decoder{} })
}

// LegacyV01Decoder is the verify-only decoder for secretscan v0.1 bodies. It
// keeps the signed JSON byte for byte, so policy reads exactly what the v0.1
// attestor signed (its findings' match, secret and entropy fields included),
// and it can produce nothing.
type LegacyV01Decoder struct {
	raw json.RawMessage
}

func (d *LegacyV01Decoder) Name() string                 { return legacyV01Name }
func (d *LegacyV01Decoder) Type() string                 { return LegacyV01Type }
func (d *LegacyV01Decoder) RunType() attestation.RunType { return RunType }

func (d *LegacyV01Decoder) Schema() *jsonschema.Schema {
	return jsonschema.Reflect(map[string]any{})
}

func (d *LegacyV01Decoder) Attest(_ *attestation.AttestationContext) error {
	return errLegacyDecodeOnly
}

func (d *LegacyV01Decoder) MarshalJSON() ([]byte, error) {
	if len(d.raw) == 0 {
		return []byte("{}"), nil
	}
	return d.raw, nil
}

// UnmarshalJSON accepts only a JSON object: a v0.1 predicate was always one.
func (d *LegacyV01Decoder) UnmarshalJSON(data []byte) error {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(data, &probe); err != nil {
		return fmt.Errorf("secretscan v0.1: decode predicate: %w", err)
	}
	if probe == nil {
		return errors.New("secretscan v0.1: predicate is null, not an object")
	}
	d.raw = bytes.Clone(data)
	return nil
}
