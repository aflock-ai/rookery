// Copyright 2025 The Witness Contributors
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

// Package secretscan provides functionality for detecting secrets and sensitive information.
// This file (digest.go) handles the secure hashing of detected secrets.
package secretscan

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
)

// fingerprintLabel separates this use of the key from any other.
const fingerprintLabel = "cilock/secretscan/v0.2\x00"

// fingerprintScopeRun is the only scope this attestor emits today: a key
// drawn per run that never leaves the process.
const fingerprintScopeRun = "run"

// newFingerprintKey draws a fresh 32-byte key. crypto/rand.Read does not fail
// on any supported platform (it panics rather than return short).
func newFingerprintKey() []byte {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	return k
}

// fingerprint returns the finding fingerprint of a secret: HMAC-SHA256 under
// the run's key, labelled. A missing key is replaced by a fresh one, never
// used empty: an HMAC under an empty key is as confirmable as a plain hash.
func (a *Attestor) fingerprint(secret string) string {
	if len(a.fingerprintKey) == 0 {
		a.fingerprintKey = newFingerprintKey()
	}
	mac := hmac.New(sha256.New, a.fingerprintKey)
	mac.Write([]byte(fingerprintLabel))
	mac.Write([]byte(secret))
	return "hmac-sha256:" + hex.EncodeToString(mac.Sum(nil))
}

// resetFingerprintKey zeroes the current key and draws a fresh one.
func (a *Attestor) resetFingerprintKey() {
	a.clearFingerprintKey()
	a.fingerprintKey = newFingerprintKey()
}

// clearFingerprintKey zeroes and drops the run's key; the next fingerprint
// draws a new one.
func (a *Attestor) clearFingerprintKey() {
	clear(a.fingerprintKey)
	a.fingerprintKey = nil
}
