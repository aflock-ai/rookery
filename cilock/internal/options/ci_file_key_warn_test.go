// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package options

import (
	"strings"
	"testing"
)

// clearCIProviders unsets every variable CIProviderFromEnv reads, so a test
// run inside a real CI job does not look like one it did not set up.
func clearCIProviders(t *testing.T) {
	t.Helper()
	for _, k := range []string{"GITLAB_CI", "GITHUB_ACTIONS", "ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "BUILDKITE", "CIRCLECI"} {
		t.Setenv(k, "")
	}
}

// TestPreflightWarnsFileKeyInCI: a CI job that signs with a file key (the
// masked-variable pattern, #24734) still runs, and the log says the key is long
// lived and names the keyless route. The warning fires with --offline too,
// where the identity gate itself stands down.
func TestPreflightWarnsFileKeyInCI(t *testing.T) {
	for name, tc := range map[string]struct {
		args    []string
		refused bool // the run itself is refused, for its own reason; the warning still applies
	}{
		"key":          {args: []string{"--platform-url", "https://platform.example.com", "--signer-file-key-path", "/tmp/key.pem"}},
		"key and cert": {args: []string{"--platform-url", "https://platform.example.com", "--signer-file-key-path", "/tmp/key.pem", "--signer-file-cert-path", "/tmp/cert.pem"}},
		"offline":      {args: []string{"--offline", "--signer-file-key-path", "/tmp/key.pem"}},
		// --countersign keeps the keyless identity, and this GitLab job declared no id token: refused (fail closed).
		"countersign key": {args: []string{"--platform-url", "https://platform.example.com", "--signer-file-key-path", "/tmp/key.pem", "--countersign"}, refused: true},
	} {
		args := tc.args
		t.Run(name, func(t *testing.T) {
			isolateCredentialStore(t)
			clearCIProviders(t)
			t.Setenv("GITLAB_CI", "true")
			logs := captureLogs(t)
			cmd, ro := newRunCmd(t)
			if err := cmd.ParseFlags(args); err != nil {
				t.Fatalf("ParseFlags: %v", err)
			}
			ro.ResolvePlatformDefaults(cmd)
			err := ro.PreflightIdentity(cmd)
			if tc.refused && (err == nil || !strings.Contains(err.Error(), "GitLab")) {
				t.Fatalf("want the GitLab keyless refusal, got %v", err)
			}
			if !tc.refused && err != nil {
				t.Fatalf("a file-key run must not be refused, got %v", err)
			}
			out := logs.all()
			for _, want := range []string{"file key", "gitlab", "long-lived", "keyless"} {
				if !strings.Contains(out, want) {
					t.Fatalf("log %q is missing %q", out, want)
				}
			}
		})
	}
}

// TestPreflightNoFileKeyWarning: outside CI, or in CI without a file key, there
// is nothing to warn about.
func TestPreflightNoFileKeyWarning(t *testing.T) {
	cases := map[string]struct {
		gitlab bool
		args   []string
	}{
		"file key outside CI": {false, []string{"--platform-url", "https://platform.example.com", "--signer-file-key-path", "/tmp/key.pem"}},
		"CI keyless":          {true, []string{"--platform-url", "https://platform.example.com"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			isolateCredentialStore(t)
			clearCIProviders(t)
			if tc.gitlab {
				t.Setenv("GITLAB_CI", "true")
			}
			logs := captureLogs(t)
			cmd, ro := newRunCmd(t)
			if err := cmd.ParseFlags(tc.args); err != nil {
				t.Fatalf("ParseFlags: %v", err)
			}
			ro.ResolvePlatformDefaults(cmd)
			// A GitLab job with no file key and no id token has neither path: refused before the build.
			err := ro.PreflightIdentity(cmd)
			if tc.gitlab && err == nil {
				t.Fatal("a GitLab job with no id token and no key must be refused")
			}
			if !tc.gitlab && err != nil {
				t.Fatalf("a file-key run outside CI must not be refused, got %v", err)
			}
			if strings.Contains(logs.all(), "file key") {
				t.Fatalf("unexpected file-key warning: %q", logs.all())
			}
		})
	}
}
