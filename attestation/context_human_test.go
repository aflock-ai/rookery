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

package attestation

import "testing"

// The human signer is never assumed: only WithHumanSigner sets it.
func TestHumanSignerIsOnlySetByItsOption(t *testing.T) {
	ctx, err := NewContext("s", nil, WithWorkingDir(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	if ctx.HumanSigner() {
		t.Fatal("a context with no WithHumanSigner reports a human signer")
	}
	ctx, err = NewContext("s", nil, WithWorkingDir(t.TempDir()), WithHumanSigner())
	if err != nil {
		t.Fatal(err)
	}
	if !ctx.HumanSigner() {
		t.Fatal("WithHumanSigner did not record the human signer")
	}
}
