// Copyright 2026 The Aflock Authors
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

package fulcio

import "crypto/ecdsa"

// WithSessionKey makes Signer request its leaf for the ALPS 2 session key
// instead of a fresh key. The node holds that key in memory and requests the
// leaf itself (docs/design/planned/alps2-node-signer.md section 5.2, B7).
func WithSessionKey(key *ecdsa.PrivateKey) Option {
	return func(fsp *FulcioSignerProvider) {
		fsp.SessionKey = key
	}
}
