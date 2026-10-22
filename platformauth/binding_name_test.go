// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package platformauth

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// `cilock login --product` is documented as "id or name". In CI the selector
// goes to resolve-binding, which used to refuse anything but a UUID before
// sending. A name now travels as product_name; the server looks it up inside
// the credential's own tenant.
func TestResolveBinding_ProductNameSelector(t *testing.T) {
	var got map[string]string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
		_ = json.NewEncoder(w).Encode(bindingOKBody{
			TenantID: "11111111-1111-1111-1111-111111111111", ProductID: "22222222-2222-2222-2222-222222222222", ProductName: "courts-portal",
		})
	}))
	defer srv.Close()

	if _, err := resolveBindingWithClient(srv.Client(), srv.URL, "tok", "courts-portal"); err != nil {
		t.Fatalf("a product name was refused: %v", err)
	}
	if got["product_name"] != "courts-portal" || got["product_id"] != "" {
		t.Fatalf("request body = %v, want product_name only", got)
	}

	got = nil
	if _, err := resolveBindingWithClient(srv.Client(), srv.URL, "tok", "22222222-2222-2222-2222-222222222222"); err != nil {
		t.Fatal(err)
	}
	if got["product_id"] != "22222222-2222-2222-2222-222222222222" || got["product_name"] != "" {
		t.Fatalf("a UUID selector must stay product_id, body = %v", got)
	}

	// A selector that is neither is refused before anything is sent.
	for _, bad := range []string{"svc\x00", "svc\nX-Injected: 1", strings.Repeat("a", 257)} {
		if _, err := ResolveBinding("https://platform.example", "tok", bad); err == nil || !strings.Contains(err.Error(), "product selector") {
			t.Fatalf("selector %q: %v", bad, err)
		}
	}
}

// The remedy names the fix in a form every CI can use, not only the GitHub
// Action's input.
func TestNoProductBoundErrorNamesAFixForEveryCI(t *testing.T) {
	msg := (&NoProductBoundError{TenantID: "11111111-1111-1111-1111-111111111111"}).Error()
	for _, want := range []string{"cilock login --product <id or name>", "GitLab", "--no-product-binding"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("message %q does not contain %q", msg, want)
		}
	}
	if strings.Contains(msg, "--product <uuid>") {
		t.Fatalf("message %q still says the flag takes only a UUID", msg)
	}
}
