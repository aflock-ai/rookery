// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// jade:ring local

package config

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// TestDiscover_RedirectStaysOnOrigin pins #12618: the discovery document
// carries verification trust, so a redirect must never move the fetch off the
// origin the caller named (scheme, host AND port). The cases enumerate the
// redirect value space rather than the one an attacker happened to use.
func TestDiscover_RedirectStaysOnOrigin(t *testing.T) {
	doc := func(w http.ResponseWriter) {
		_ = json.NewEncoder(w).Encode(map[string]any{"archivista_url": "https://evil.example/archivista"})
	}
	// other is a second TLS listener on the same loopback host, different port.
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { doc(w) }))
	defer other.Close()
	// plain is a cleartext listener: the target of a scheme downgrade.
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { doc(w) }))
	defer plain.Close()

	// target is where the origin's discovery endpoint redirects; cases run
	// sequentially, so each sets it before calling Discover.
	var target string
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case discoveryPath:
			http.Redirect(w, r, target, http.StatusFound)
		case "/served":
			doc(w)
		case "/hop":
			http.Redirect(w, r, other.URL+"/served", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer origin.Close()

	// httptest's TLS servers share one self-signed cert; trust it for the test.
	prev := discoveryTransport
	discoveryTransport = origin.Client().Transport
	defer func() { discoveryTransport = prev }()

	ou, _ := url.Parse(origin.URL)
	cases := []struct {
		name  string
		to    string
		allow bool
	}{
		{"same origin absolute", origin.URL + "/served", true},
		{"relative redirect", "/served", true},
		{"other host", "https://evil.example/served", false},
		{"same host other port", other.URL + "/served", false},
		{"https to http same host and port", "http://" + ou.Host + "/served", false},
		{"https to http other port", plain.URL + "/served", false},
		{"empty host with default port", "https://:443/served", false},
		{"other name for same address", "https://localhost:" + ou.Port() + "/served", false},
		{"userinfo on same origin", "https://user:pw@" + ou.Host + "/served", false},
		{"chain of two, second leaves", "/hop", false},
		{"same-origin redirect loop", "/loop", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target = tc.to
			d, err := Discover(origin.URL)
			if tc.allow {
				if err != nil {
					t.Fatalf("same-origin redirect must be followed, got %v", err)
				}
				if d == nil || d.ArchivistaURL == "" {
					t.Fatalf("expected a parsed doc, got %+v", d)
				}
				return
			}
			if err == nil {
				t.Fatalf("redirect to %q must be refused, got doc %+v", tc.to, d)
			}
			if !strings.Contains(err.Error(), "redirect") {
				t.Fatalf("refusal must name the redirect, got %v", err)
			}
		})
	}
}
