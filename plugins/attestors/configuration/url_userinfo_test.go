// jade:ring local
//
// Copyright 2026 TestifySec, Inc.

package configuration

import (
	"strings"
	"testing"
)

// Audit 2026-11-20 finding 5: a flag whose NAME is not sensitive still carries
// a credential in its value when the value is a URL with userinfo.
func TestAttest_RedactsURLUserinfoInFlagValues(t *testing.T) {
	a := New(WithCustomArgs([]string{
		"cilock", "run",
		"--archivista-server", "https://user:s3cretpw@archivista.example.com/api",
		"--platform-url=https://ghp_abcdefghijklmnop@platform.example.com",
		"--timestamp-servers", "https://tsa.example.com/?token=queryTok123456",
		"--workingdir", "/home/runner/work",
	}))
	if err := a.Attest(nil); err != nil {
		t.Fatalf("Attest: %v", err)
	}
	for k, v := range a.Flags {
		for _, secret := range []string{"s3cretpw", "ghp_abcdefghijklmnop", "queryTok123456"} {
			if strings.Contains(v, secret) {
				t.Errorf("flag %q still carries %q: %q", k, secret, v)
			}
		}
	}
	if got := a.Flags["archivista-server"]; !strings.Contains(got, "archivista.example.com/api") {
		t.Errorf("host and path must stay as provenance: %q", got)
	}
	if got := a.Flags["workingdir"]; got != "/home/runner/work" {
		t.Errorf("a non-secret value must be untouched: %q", got)
	}
}
