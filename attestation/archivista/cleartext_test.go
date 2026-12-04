// jade:ring local
// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package archivista

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"testing"

	"github.com/aflock-ai/rookery/attestation/credguard"
)

// TestCleartextRefusalIsTerminal: the transport refusing to send the
// credential over cleartext (#24994) arrives as a *url.Error, which is
// otherwise a retryable transport failure. Every attempt goes to the same
// http:// URL and is refused alike, so it is terminal.
func TestCleartextRefusalIsTerminal(t *testing.T) {
	err := &url.Error{Op: "Post", URL: "http://plain.example.test/upload", Err: fmt.Errorf("%w: scheme \"http\"", credguard.ErrCleartextCredential)}
	bucket, reason := classify(context.Background(), context.Background(), err)
	if bucket != classTerminal || reason != reasonCleartext {
		t.Fatalf("classify = %s/%s, want %s/%s", bucket, reason, classTerminal, reasonCleartext)
	}
}

// TestWithRootCAsGuardsItsTransport: the transport WithRootCAs builds refuses
// a credential over cleartext whatever http.DefaultTransport is.
func TestWithRootCAsGuardsItsTransport(t *testing.T) {
	c := New("https://archivista.example.test", WithRootCAs(x509.NewCertPool()))
	req, _ := http.NewRequest(http.MethodGet, "http://plain.example.test/download/x", nil)
	req.Header.Set("Authorization", "Bearer x")
	_, err := c.client.Transport.RoundTrip(req) //nolint:bodyclose // refused, no response
	if !errors.Is(err, credguard.ErrCleartextCredential) {
		t.Fatalf("err = %v, want the cleartext refusal", err)
	}
}
