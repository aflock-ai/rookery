// jade:ring local
// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package archivista

import (
	"context"
	"net/http"
	"testing"
	"time"
)

type recordingTransport struct{ hits int }

func (r *recordingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	r.hits++
	return &http.Response{StatusCode: http.StatusTeapot, Body: http.NoBody, Header: http.Header{}}, nil
}

// WithTransport sends every request through the caller's RoundTripper and
// keeps the client's timeout and same-origin redirect policy.
func TestWithTransportKeepsTimeoutAndRedirectPolicy(t *testing.T) {
	rt := &recordingTransport{}
	c := New("https://archivista.example", WithTimeout(7*time.Second), WithTransport(rt))
	if _, err := c.DownloadRaw(context.Background(), "g"); err == nil {
		t.Fatal("want the teapot status error")
	}
	if rt.hits != 1 {
		t.Fatalf("transport saw %d requests, want 1", rt.hits)
	}
	if c.client.Timeout != 7*time.Second {
		t.Fatalf("timeout %v, want 7s", c.client.Timeout)
	}
	if c.client.CheckRedirect == nil {
		t.Fatal("the same-origin redirect policy was dropped")
	}
	if New("https://a.example", WithTransport(nil)).client.Transport != nil {
		t.Fatal("a nil transport must change nothing")
	}
}
