// jade:ring local

// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package options

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

// docs/design/planned/gitlab-ci-tenant-binding.md section 7.4: a GitLab
// project's trust lets its CI jobs upload and verify their own commit, the
// same grant the platform card writes, so either reuses the other's row. The
// platform confines the verify to the job's own commit and project. Other
// providers keep the upload alone.
func TestResolve_GitLabTrustLetsTheJobVerifyItsOwnCommit(t *testing.T) {
	for _, c := range []struct {
		name string
		o    TrustOptions
		want []string
	}{
		{"gitlab", TrustOptions{Provider: "gitlab", Slug: "4242", Host: "gitlab.acme.com"}, []string{"attestation:upload", "attestation:verify"}},
		{"gitlab --verify", TrustOptions{Provider: "gitlab", Slug: "4242", Verify: true}, []string{"attestation:upload", "attestation:verify", "attestation:read"}},
		{"gitlab --scope", TrustOptions{Provider: "gitlab", Slug: "4242", Scopes: []string{"attestation:upload"}}, []string{"attestation:upload"}},
		{"github", TrustOptions{Provider: "github", Slug: "acme/app"}, []string{"attestation:upload"}},
		{"generic", TrustOptions{Issuer: "https://oidc.corp.example", Subject: "x"}, []string{"attestation:upload"}},
	} {
		o := c.o
		o.PlatformURL = testPlatform
		r, err := o.Resolve("t")
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if !reflect.DeepEqual(r.Scopes, c.want) {
			t.Errorf("%s: scopes = %v, want %v", c.name, r.Scopes, c.want)
		}
	}
}

// The idempotent create's CONFLICT (an active credential of that name with
// another grant) is typed, with the fields that differ, so `cilock trust`
// can name the remedy for a project trusted before CI verify.
func TestCreateOIDCCredential_ConflictIsTyped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"errors":[{"message":"an active OIDC credential named \"gitlab:4242\" (id c-1) already exists in this tenant with a different scopes; revoke it first to replace it, or choose another name","extensions":{"code":"CONFLICT","credentialId":"c-1","fields":["scopes"]}}],"data":null}`))
	}))
	defer srv.Close()
	_, err := CreateOIDCCredential(context.Background(), srv.URL, "tok", &ResolvedTrust{Name: "gitlab:4242"})
	var conflict *TrustConflictError
	if !errors.As(err, &conflict) {
		t.Fatalf("want a TrustConflictError, got %v", err)
	}
	if !reflect.DeepEqual(conflict.Fields, []string{"scopes"}) {
		t.Errorf("fields = %v", conflict.Fields)
	}
	if conflict.Error() != err.Error() || err.Error() == "" {
		t.Errorf("the message is the platform's: %q", err.Error())
	}

	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"errors":[{"message":"forbidden"}],"data":null}`))
	}))
	defer plain.Close()
	_, err = CreateOIDCCredential(context.Background(), plain.URL, "tok", &ResolvedTrust{Name: "x"})
	if err == nil || errors.As(err, &conflict) {
		t.Fatalf("a refusal that is not a conflict stays untyped: %v", err)
	}
}
