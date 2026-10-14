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

package options

import (
	"strings"
	"testing"

	_ "github.com/aflock-ai/rookery/plugins/signers/file"
	_ "github.com/aflock-ai/rookery/plugins/signers/fulcio"
)

// TestSignCountersign_KeepsKeylessBesideExplicitKey is the opt-in side of
// #6028: with --countersign, an explicit key no longer stands the platform
// keyless identity down. Both providers resolve, and the platform TSA is
// derived so every signature on the envelope is timestamped.
func TestSignCountersign_KeepsKeylessBesideExplicitKey(t *testing.T) {
	const platform = "https://platform.example.com"
	isolateCredentialStore(t)
	stubGitHubOIDC(t)

	cmd, so := newSignCmd(t)
	if err := cmd.ParseFlags([]string{
		"--platform-url", platform,
		"--signer-file-key-path", "/tmp/local-key.pem",
		"--countersign",
	}); err != nil {
		t.Fatal(err)
	}
	so.ResolvePlatformDefaults(cmd)

	providers := signerProvidersFromChanged(cmd)
	if _, ok := providers["file"]; !ok || len(providers) != 2 {
		t.Fatalf("resolved signer providers = %v, want {file, fulcio}", providers)
	}
	if _, ok := providers["fulcio"]; !ok {
		t.Fatalf("resolved signer providers = %v, want the keyless fulcio signer too", providers)
	}
	if !so.Countersign {
		t.Fatal("--countersign did not bind to SignOptions.Countersign")
	}
	if len(so.TimestampServers) != 1 || !strings.HasPrefix(so.TimestampServers[0], "https://") {
		t.Fatalf("countersigned keyless envelope must get the platform TSA, got %v", so.TimestampServers)
	}
}

// TestRunCountersign_StillRequiresAnIdentity: under --countersign the local key
// does not satisfy the identity gate on its own, because the operator asked
// for the platform signature as well. A run with no login and no CI identity
// is refused before the build instead of shipping a single signature.
func TestRunCountersign_StillRequiresAnIdentity(t *testing.T) {
	isolateCredentialStore(t)
	clearAmbientOIDC(t)

	cmd, ro := newRunCmd(t)
	if err := cmd.ParseFlags([]string{
		"--platform-url", "https://platform.example.com",
		"--signer-file-key-path", "/tmp/local-key.pem",
		"--countersign",
	}); err != nil {
		t.Fatal(err)
	}
	ro.ResolvePlatformDefaults(cmd)
	err := ro.PreflightIdentity(cmd)
	if err == nil || !strings.Contains(err.Error(), "not signed in") {
		t.Fatalf("want the not-signed-in refusal, got %v", err)
	}

	// Without --countersign the same command signs with the local key alone,
	// exactly as before.
	cmd, ro = newRunCmd(t)
	if err := cmd.ParseFlags([]string{
		"--platform-url", "https://platform.example.com",
		"--signer-file-key-path", "/tmp/local-key.pem",
	}); err != nil {
		t.Fatal(err)
	}
	ro.ResolvePlatformDefaults(cmd)
	if err := ro.PreflightIdentity(cmd); err != nil {
		t.Fatalf("a local key without --countersign must pass the gate, got %v", err)
	}
}
