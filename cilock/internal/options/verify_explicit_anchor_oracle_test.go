// jade:ring local

// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package options

import (
	"encoding/base64"
	"strings"
	"testing"
)

// TestExplicitPlatformAnchorFileIsNotAReadOracle: over cilockd's MCP tool the
// caller chooses the --platform-anchor path, so a refusal names the path and a
// fixed reason and never the file's bytes: no block type, no parser excerpt,
// and no digest of a certificate the caller pointed it at.
func TestExplicitPlatformAnchorFileIsNotAReadOracle(t *testing.T) {
	const marker = "TOPSECRETMARKER"
	root := newTestCert(t, "root", nil)
	foreign := newTestCert(t, "some other root on disk", nil)
	srv := anchorDiscoveryStub(t, root.pem)
	secretB64 := base64.StdEncoding.EncodeToString([]byte(marker + marker + marker))
	files := map[string]string{
		"a block of another type": "-----BEGIN " + marker + "-----\nAAAA\n-----END " + marker + "-----\n",
		"text before":             marker + "\n" + root.pem,
		"text after":              root.pem + marker + "\n",
		"unparseable certificate": "-----BEGIN CERTIFICATE-----\n" + secretB64 + "\n-----END CERTIFICATE-----\n",
		"PEM headers":             strings.Replace(root.pem, "-----BEGIN CERTIFICATE-----\n", "-----BEGIN CERTIFICATE-----\nX-Note: "+marker+"\n\n", 1),
		"a foreign valid root":    foreign.pem,
	}
	for name, body := range files {
		t.Run(name, func(t *testing.T) {
			isolateCredentialStore(t)
			path := writeTemp(t, body)
			_, err := resolveVerifyAnchor(t, "--platform-url", srv.URL, "--platform-anchor", path)
			if err == nil {
				t.Fatal("accepted")
			}
			msg := err.Error()
			for _, leak := range []string{marker, secretB64, foreign.digest()} {
				if strings.Contains(msg, leak) {
					t.Fatalf("SECURITY: refusal echoes file content %q: %s", leak, msg)
				}
			}
			if !strings.Contains(msg, path) && name != "a foreign valid root" {
				t.Fatalf("refusal %q does not name the path", msg)
			}
		})
	}
}
