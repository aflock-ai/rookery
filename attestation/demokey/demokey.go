// Copyright 2026 The Witness Contributors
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

// Package demokey is the well-known demo signing key `cilock run
// --pushgate-demo` signs with. Its private half is deliberately public: a
// signature by it proves only that some run produced the result, never who
// ran it. That is the Pushgate try sandbox's trust ("demo trust: any key"),
// and nowhere else's: policy hardening refuses a policy that trusts KeyID
// (policy.HardeningOptions.RejectDemoKey), so the published private key can
// never satisfy a real policy. The sandbox verifies uploads with PublicPEM
// (jade/factory/edge/try/src/demokey.js carries the same bytes).
package demokey

import (
	"bytes"
	"sync"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// PrivatePEM is the demo signing key (SEC1 EC P-256). It is public on purpose.
//
//nolint:gosec // G101: a published demo key by design; RejectDemoKey keeps it out of real trust.
const PrivatePEM = `-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIOuKKbaq632C0u/R7VmZGaxZDWY2ccBzFOcsqjL7PMXGoAoGCCqGSM49
AwEHoUQDQgAExoXqMuh10oq17DlmYayrqC9V5cVNP1jgPGN9gM0aZAwqeTOXHT3I
K7Hx8hNMZO7V3dLes/MGJSV4WfJf/X1/+Q==
-----END EC PRIVATE KEY-----
`

// PublicPEM is the demo key's public half.
const PublicPEM = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAExoXqMuh10oq17DlmYayrqC9V5cVN
P1jgPGN9gM0aZAwqeTOXHT3IK7Hx8hNMZO7V3dLes/MGJSV4WfJf/X1/+Q==
-----END PUBLIC KEY-----
`

var (
	keyIDOnce sync.Once
	keyID     string
)

// KeyID is the demo key's id as cilock computes it (SHA-256 of the
// re-encoded public key), the value a policy would list it under.
func KeyID() string {
	keyIDOnce.Do(func() {
		v, err := cryptoutil.NewVerifierFromReader(bytes.NewReader([]byte(PublicPEM)))
		if err != nil {
			panic("demokey: embedded public key does not parse: " + err.Error())
		}
		id, err := v.KeyID()
		if err != nil {
			panic("demokey: key id: " + err.Error())
		}
		keyID = id
	})
	return keyID
}
