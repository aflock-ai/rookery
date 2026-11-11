// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// jade:ring local

package cli

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/platformauth"
)

const (
	ambientPlatform = "https://platform.example.com"
	ambientSub      = "repo:testifysec@87545603/ion-evidence-mock@1452747239:ref:refs/heads/main"
)

func fakeJWT(sub string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"RS256"}`)) + "." + enc([]byte(`{"sub":"`+sub+`"}`)) + ".sig"
}

// stubAmbient puts doctor in a CI job with an ambient OIDC identity whose
// resolve-binding answer is resolve. It records the audience doctor mints for.
func stubAmbient(t *testing.T, mintErr error, resolve func(platformURL, bearer, sel string) (platformauth.Binding, error)) *string {
	t.Helper()
	oa, om, or := doctorWorkflowOIDCAvailable, doctorMintCIToken, doctorResolveBinding
	t.Cleanup(func() { doctorWorkflowOIDCAvailable, doctorMintCIToken, doctorResolveBinding = oa, om, or })
	var aud string
	doctorWorkflowOIDCAvailable = func() bool { return true }
	doctorMintCIToken = func(audience string) (string, error) {
		aud = audience
		if mintErr != nil {
			return "", mintErr
		}
		return fakeJWT(ambientSub), nil
	}
	doctorResolveBinding = resolve
	return &aud
}

func ambientReport() *DoctorReport {
	r := &DoctorReport{OK: true}
	checkIdentity(r, ambientPlatform, nil, nil, false, "", nil, ambientPlatform+"/archivista", ambientPlatform+"/archivista")
	return r
}

// In CI with an ambient OIDC identity and a matching `cilock trust` row,
// `cilock run` uploads with no stored session. Doctor used to print
// "! logged-in no stored session" and "! upload-auth no session bearer" there
// (#18640). It now asks resolve-binding with the login-audience token.
func TestDoctorAmbientCIIdentityTrusted(t *testing.T) {
	aud := stubAmbient(t, nil, func(_, bearer, _ string) (platformauth.Binding, error) {
		if bearer != fakeJWT(ambientSub) {
			t.Errorf("resolve-binding must get the minted login token")
		}
		return platformauth.Binding{TenantID: "t", TenantName: "acme", ProductID: "p", ProductName: "ion"}, nil
	})
	r := ambientReport()
	if *aud != ambientPlatform+"/login" {
		t.Errorf("doctor must mint for the login audience, got %q", *aud)
	}
	up := findCheck(r, checkNameUploadAuth)
	if up == nil || up.Status != doctorPass || !strings.Contains(up.Detail, "trusted CI identity") {
		t.Fatalf("upload-auth: want pass (trusted CI identity), got %#v", up)
	}
	if !strings.Contains(up.Detail, "acme") {
		t.Errorf("name the tenant: %q", up.Detail)
	}
	if li := findCheck(r, checkNameLoggedIn); li == nil || li.Status != doctorPass {
		t.Fatalf("logged-in: an ambient CI identity needs no session, got %#v", li)
	}
	for _, c := range r.Checks {
		if strings.Contains(c.Hint, "cilock login") {
			t.Errorf("check %s steers a trusted CI job to cilock login: %#v", c.Name, c)
		}
		if strings.Contains(c.Detail+c.Hint, fakeJWT(ambientSub)) {
			t.Errorf("check %s prints the token", c.Name)
		}
	}
	if !r.OK {
		t.Error("a trusted CI identity is a passing report")
	}
}

// A `cilock login --workflow-identity` marker stores no bearer; the run
// re-mints the job token, so doctor checks that path instead of warning.
func TestDoctorAmbientCIIdentityWithWorkflowMarker(t *testing.T) {
	stubAmbient(t, nil, func(string, string, string) (platformauth.Binding, error) {
		return platformauth.Binding{TenantName: "acme", ProductName: "ion"}, nil
	})
	marker := &auth.Credential{AuthMode: auth.AuthModeWorkflowOIDC, PlatformURL: ambientPlatform}
	r := &DoctorReport{OK: true}
	checkIdentity(r, ambientPlatform, marker, nil, false, "", nil, ambientPlatform+"/archivista", ambientPlatform+"/archivista")
	if up := findCheck(r, checkNameUploadAuth); up == nil || up.Status != doctorPass {
		t.Fatalf("got %#v", up)
	}
}

// `cilock login --workflow-identity --product X` stores the selected product
// on the marker, and the run passes it to resolve-binding to pick one of a
// repository's several products. Doctor must send the same selector, or it
// asks an ambiguous question the run never asks and fails a valid setup.
func TestDoctorAmbientCIIdentityWorkflowMarkerSendsSelectedProduct(t *testing.T) {
	var gotSel string
	stubAmbient(t, nil, func(_, _, sel string) (platformauth.Binding, error) {
		gotSel = sel
		if sel == "" {
			return platformauth.Binding{}, errors.New("ambiguous_product")
		}
		return platformauth.Binding{TenantName: "acme", ProductID: sel, ProductName: "ion"}, nil
	})
	marker := &auth.Credential{AuthMode: auth.AuthModeWorkflowOIDC, PlatformURL: ambientPlatform, ProductID: "prod-7"}
	r := &DoctorReport{OK: true}
	checkIdentity(r, ambientPlatform, marker, nil, false, "", nil, ambientPlatform+"/archivista", ambientPlatform+"/archivista")
	if gotSel != "prod-7" {
		t.Errorf("resolve-binding selector: want the marker's product prod-7, got %q", gotSel)
	}
	if up := findCheck(r, checkNameUploadAuth); up == nil || up.Status != doctorPass {
		t.Fatalf("upload-auth: a marker with a selected product is a valid setup, got %#v", up)
	}
}

// A 401 names the subject the platform refused and the trust command.
func TestDoctorAmbientCIIdentityNotTrusted(t *testing.T) {
	stubAmbient(t, nil, func(string, string, string) (platformauth.Binding, error) {
		return platformauth.Binding{}, &platformauth.IdentityNotTrustedError{Status: 401, Msg: "resolve-binding: 401: unauthenticated"}
	})
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("GITHUB_REPOSITORY", "testifysec/ion-evidence-mock")
	r := ambientReport()
	up := findCheck(r, checkNameUploadAuth)
	if up == nil || up.Status != doctorFail {
		t.Fatalf("upload-auth: a refused identity fails the run, got %#v", up)
	}
	if !strings.Contains(up.Detail, "401") || !strings.Contains(up.Detail, ambientSub) {
		t.Errorf("show the status and the refused subject: %q", up.Detail)
	}
	if !strings.Contains(up.Hint, "cilock trust github testifysec/ion-evidence-mock") {
		t.Errorf("hint the trust command: %q", up.Hint)
	}
	if r.OK {
		t.Error("report must not be ok")
	}
}

func TestDoctorAmbientCIIdentityEndpointUnavailable(t *testing.T) {
	stubAmbient(t, nil, func(string, string, string) (platformauth.Binding, error) {
		return platformauth.Binding{}, &platformauth.BindingUnavailableError{Reason: "503"}
	})
	if up := findCheck(ambientReport(), checkNameUploadAuth); up == nil || up.Status != doctorWarn {
		t.Fatalf("an unreachable endpoint is unknown, not a verdict: %#v", up)
	}
}

// The identity is trusted but the repository maps to no product: the run
// fails at the binding gate, so doctor fails too, and says why.
func TestDoctorAmbientCIIdentityTrustedButUnmapped(t *testing.T) {
	stubAmbient(t, nil, func(string, string, string) (platformauth.Binding, error) {
		return platformauth.Binding{}, errors.New("repository_not_mapped")
	})
	r := ambientReport()
	up := findCheck(r, checkNameUploadAuth)
	if up == nil || up.Status != doctorFail || !strings.Contains(up.Detail, "repository_not_mapped") {
		t.Fatalf("got %#v", up)
	}
}

func TestDoctorAmbientCIIdentityMintFails(t *testing.T) {
	stubAmbient(t, errors.New("id-token endpoint 403"), func(string, string, string) (platformauth.Binding, error) {
		t.Fatal("no token, no resolve-binding call")
		return platformauth.Binding{}, nil
	})
	up := findCheck(ambientReport(), checkNameUploadAuth)
	if up == nil || up.Status != doctorWarn || !strings.Contains(up.Detail, "id-token endpoint 403") {
		t.Fatalf("got %#v", up)
	}
}
