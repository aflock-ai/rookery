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

package auth

// SealKey is one device-flow ceremony's recipient for a sealed agent
// credential: the agent-enroll scheme of agentenrollseal.go, for another
// client that asks the platform to mint a principal in its ceremony (the
// cilock-node approval, docs/design/planned/node-approval-device-flow.md §3).
// The private half and the state live only in this value: nothing writes
// them anywhere, so a credential sealed to them opens only in this process.
type SealKey struct {
	key   *enrollSealKey
	state string
	// hybrid is set once OfferHybrid handed out seal_kem.
	hybrid bool
}

// NewSealKey mints the per-ceremony keypair and the state bound into the seal.
func NewSealKey() (*SealKey, error) {
	key, err := newEnrollSealKey()
	if err != nil {
		return nil, err
	}
	state, err := newState()
	if err != nil {
		return nil, err
	}
	return &SealKey{key: key, state: state}, nil
}

// PublicKeyB64 is the request's seal_pub: the uncompressed P-256 point,
// base64url without padding.
func (s *SealKey) PublicKeyB64() string { return s.key.PublicKeyB64() }

// State is the request's state, the seal's additional authenticated data.
func (s *SealKey) State() string { return s.state }

// OfferHybrid is the request's seal_kem, the suite 0x02 public key
// (agentenrollseal_hybrid.go). Send it only to a platform that lists suite 2
// in enrollment_seal_suites: an older door refuses the field. Once offered,
// Open accepts only a 0x02 answer, because a platform that took seal_kem
// seals 0x02 and a 0x01 answer is a downgrade.
func (s *SealKey) OfferHybrid() string {
	s.hybrid = true
	return s.key.HybridPublicKeyB64()
}

// Open decrypts the credential the platform sealed to this key and state.
// Every failure is the same error, as for agent enrollment.
func (s *SealKey) Open(ephemeralPubB64, sealedB64 string) (string, error) {
	return s.key.openSealedCredentialSuite(ephemeralPubB64, sealedB64, s.state, s.hybrid)
}
