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

// jade:ring local

package cli

import "testing"

// --signer-kms-ref (awskms://, hashivault://, gcpkms://, azurekms://) and
// --signer-vault-* authenticate from cilock's environment, so the wrapped
// command must not inherit those credentials. The file, fulcio and piv
// signers hold nothing there, so a build that needs AWS keeps it.
func TestSignerReadsEnvCredentials(t *testing.T) {
	for _, tc := range []struct {
		providers []string
		want      bool
	}{
		{[]string{"kms"}, true},
		{[]string{"vault"}, true},
		{[]string{"file", "kms"}, true},
		{[]string{"file"}, false},
		{[]string{"fulcio"}, false},
		{nil, false},
	} {
		p := map[string]struct{}{}
		for _, n := range tc.providers {
			p[n] = struct{}{}
		}
		if got := signerReadsEnvCredentials(p); got != tc.want {
			t.Errorf("signerReadsEnvCredentials(%v) = %v, want %v", tc.providers, got, tc.want)
		}
	}
}
