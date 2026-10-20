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

//go:build !sigstore_verify

package cli

import (
	"fmt"

	"github.com/spf13/cobra"
)

// sigstoreVerifyTag is the build tag that links sigstore-go, which only
// cilock verify-bundle uses. It brings 39 modules and about 3.4 MB, and the
// platform embeds cilock four times, so the default build (the release
// binaries included) leaves it out. Without the tag the command stays
// registered, so the CLI surface is the same in every build, and refuses
// before reading any input. cilock kyverno policy is in every build: it
// renders its trusted root from protobuf-specs (kyverno_policy.go).
const sigstoreVerifyTag = "sigstore_verify"

// errSigstoreVerifyNotBuilt names the tag and the build command, because the
// only remedy is a different binary.
func errSigstoreVerifyNotBuilt(command string) error {
	return fmt.Errorf("%s is not in this build of cilock: it needs sigstore-go, which the default build leaves out; "+
		"build cilock with -tags %s (go build -tags %s ./cmd/cilock)", command, sigstoreVerifyTag, sigstoreVerifyTag)
}

func verifyBundleRunE(*cobra.Command, verifyBundleOptions, string) error {
	return errSigstoreVerifyNotBuilt("cilock verify-bundle")
}
