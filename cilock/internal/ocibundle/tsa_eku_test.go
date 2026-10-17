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

package ocibundle

import (
	"crypto/x509"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// #13581: sigstore-go, which Kyverno and cosign v3 verify with, accepts a
// TSA whose timeStamping EKU is critical and refuses the same TSA, same key,
// serial and window, when the EKU is not critical. The platform served the
// second shape; the derivation now issues the first (judge-api pkg/pki).
func TestSigstoreGoAcceptsOnlyACriticalTSAEKU(t *testing.T) {
	signedAt := time.Now().Add(-30 * time.Minute)
	fulcio := selfSignedCA(t, "platform fulcio root")
	tsa := newFixedTimeTSA(t, signedAt.Add(time.Minute))
	raw, err := FromEnvelope(applianceVSA(t, fulcio, tsa, signedAt))
	require.NoError(t, err)

	require.NoError(t, kyvernoKeyless(t, raw, fulcio.cert, tsa), "critical EKU: verified on its timestamp")

	// The legacy platform shape: the same leaf re-issued with the EKU set
	// through ExtKeyUsage, which Go writes non-critical.
	tmpl := *tsa.leaf
	tmpl.ExtraExtensions = nil
	tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}
	legacy := *tsa
	legacy.leaf = issue(t, &tmpl, tsa.ca, &tsa.key.PublicKey)
	rawLegacy, err := FromEnvelope(applianceVSA(t, fulcio, &legacy, signedAt))
	require.NoError(t, err)
	require.ErrorContains(t, kyvernoKeyless(t, rawLegacy, fulcio.cert, &legacy), "certificate must set EKU to critical")
}
