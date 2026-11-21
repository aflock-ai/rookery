// jade:ring local
//
// Copyright 2026 TestifySec, Inc.

package environment

import (
	"strings"
	"testing"
)

// Audit 2026-11-20 finding 2: a secret typed inside a variable whose NAME is
// innocent (MAVEN_OPTS) was recorded verbatim.
func TestCaptureScrubsSecretsInsideNonSensitiveNamedValues(t *testing.T) {
	env := []string{
		"MAVEN_OPTS=-Xmx2g -Dhttp.proxyPassword=hunter2hunter2 -Dsonar.token=abcdef123456 -Dfile.encoding=UTF-8",
		"JAVA_TOOL_OPTIONS=\"-Dgpg.passphrase=correcthorse\"",
		"GRADLE_OPTS=--password pw-in-next-word --offline",
		"CURL_HEADERS=Authorization: Basic dXNlcjpwYXNzd29yZA==",
		"NODE_OPTIONS=--max-old-space-size=4096",
		"LANG=en_US.UTF-8",
	}
	for name, c := range map[string]*Capture{
		"obfuscate":      NewCapturer(),
		"filter":         NewCapturer(WithFilterVarsEnabled()),
		"default-off":    NewCapturer(WithDisableDefaultSensitiveList()),
		"keyed-excluded": NewCapturer(WithExcludeKeys([]string{"MAVEN_OPTS", "GRADLE_OPTS"})),
	} {
		t.Run(name, func(t *testing.T) {
			got := c.Capture(env)
			for k, v := range got {
				for _, secret := range []string{"hunter2hunter2", "abcdef123456", "correcthorse", "pw-in-next-word", "dXNlcjpwYXNzd29yZA"} {
					if strings.Contains(v, secret) {
						t.Errorf("%s still carries %q: %q", k, secret, v)
					}
				}
			}
			if v := got["MAVEN_OPTS"]; !strings.Contains(v, "-Dhttp.proxyPassword=******") || !strings.Contains(v, "-Xmx2g") || !strings.Contains(v, "-Dfile.encoding=UTF-8") {
				t.Errorf("only the secret values go, the rest stays: %q", v)
			}
			if got["NODE_OPTIONS"] != "--max-old-space-size=4096" || got["LANG"] != "en_US.UTF-8" {
				t.Errorf("non-secrets must be untouched: %q %q", got["NODE_OPTIONS"], got["LANG"])
			}
		})
	}
}
