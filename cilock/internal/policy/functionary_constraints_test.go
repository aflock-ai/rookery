// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package policy

import (
	"strings"
	"testing"
)

func TestValidateRootFunctionaryConstraints(t *testing.T) {
	tests := []struct {
		name        string
		constraint  string
		wantValid   bool
		wantError   string
		wantWarning string
	}{
		{
			name:       "missing common name is an error",
			constraint: `"roots":["rootA"],"dnsnames":["*"],"emails":["*"],"organizations":["*"],"uris":["spiffe://example.test/tenant/t/agent/*"]`,
			wantError:  "commonname",
		},
		{
			name:       "empty common name is an error",
			constraint: `"roots":["rootA"],"commonname":"","dnsnames":["*"],"emails":["*"],"organizations":["*"],"uris":["spiffe://example.test/tenant/t/agent/*"]`,
			wantError:  "commonname",
		},
		{
			name:        "empty dns names warns",
			constraint:  `"roots":["rootA"],"commonname":"*","dnsnames":[],"emails":["*"],"organizations":["*"],"uris":["spiffe://example.test/tenant/t/agent/*"]`,
			wantValid:   true,
			wantWarning: "dnsnames",
		},
		{
			name:        "missing emails warns",
			constraint:  `"roots":["rootA"],"commonname":"*","dnsnames":["*"],"organizations":["*"],"uris":["spiffe://example.test/tenant/t/agent/*"]`,
			wantValid:   true,
			wantWarning: "emails",
		},
		{
			name:        "empty organizations warns",
			constraint:  `"roots":["rootA"],"commonname":"*","dnsnames":["*"],"emails":["*"],"organizations":[],"uris":["spiffe://example.test/tenant/t/agent/*"]`,
			wantValid:   true,
			wantWarning: "organizations",
		},
		{
			name:        "star URI warns about every tenant",
			constraint:  `"roots":["rootA"],"commonname":"*","dnsnames":["*"],"emails":["*"],"organizations":["*"],"uris":["*"]`,
			wantValid:   true,
			wantWarning: "every tenant",
		},
		{
			name:        "unscoped SPIFFE wildcard warns about every tenant",
			constraint:  `"roots":["rootA"],"commonname":"*","dnsnames":["*"],"emails":["*"],"organizations":["*"],"uris":["spiffe://example.test/*"]`,
			wantValid:   true,
			wantWarning: "every tenant",
		},
		{
			name:        "a glob in the tenant segment warns about every tenant",
			constraint:  `"roots":["rootA"],"commonname":"*","dnsnames":["*"],"emails":["*"],"organizations":["*"],"uris":["spiffe://example.test/tenant/*/agent/*"]`,
			wantValid:   true,
			wantWarning: "every tenant",
		},
		{
			name:        "an empty tenant segment warns about every tenant",
			constraint:  `"roots":["rootA"],"commonname":"*","dnsnames":["*"],"emails":["*"],"organizations":["*"],"uris":["spiffe://example.test/tenant//agent/*"]`,
			wantValid:   true,
			wantWarning: "every tenant",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fixture := `{
				"expires":"2030-01-01T00:00:00Z",
				"roots":{"rootA":{"certificate":"Zm9v"}},
				"steps":{"build":{"name":"build",
					"functionaries":[{"type":"root","certConstraint":{` + tc.constraint + `}}],
					"attestations":[{"type":"test"}]}}
			}`

			result := validateRaw(t, fixture)
			if result.Valid != tc.wantValid {
				t.Fatalf("Valid = %v, want %v; errors=%v warnings=%v", result.Valid, tc.wantValid, result.Errors, result.Warnings)
			}
			if tc.wantError != "" && !strings.Contains(strings.Join(result.Errors, " | "), tc.wantError) {
				t.Fatalf("errors %v do not name %q", result.Errors, tc.wantError)
			}
			if tc.wantWarning != "" {
				warnings := strings.Join(result.Warnings, " | ")
				if !strings.Contains(warnings, tc.wantWarning) || !strings.Contains(warnings, "--policy-hardening enforce") {
					t.Fatalf("warnings must name %q and --policy-hardening enforce; got %v", tc.wantWarning, result.Warnings)
				}
			}
		})
	}
}

// TestValidateCertListIsAnd covers #15102. The matcher reads a certConstraint
// SAN list as AND: every non-empty entry must be met by a distinct value on the
// one certificate (attestation/policy constraints.go checkSANConstraint), unless
// some entry is exactly "*". judge-local-ring v1 shipped a functionary whose
// author meant "this email OR any @testifysec.com address"; it admits no
// platform-issued certificate, and validate said nothing.
func TestValidateCertListIsAnd(t *testing.T) {
	const tenantURI = `"spiffe://example.test/tenant/t/agent/*"`
	tests := []struct {
		name  string
		field string
		lists string
		warn  bool
	}{
		{name: "exact plus glob email, the live judge-local-ring functionary", field: "emails",
			lists: `"dnsnames":["*"],"emails":["colek42@gmail.com","*@testifysec.com"],"organizations":["*"],"uris":[` + tenantURI + `]`, warn: true},
		{name: "two exact emails", field: "emails",
			lists: `"dnsnames":["*"],"emails":["a@example.test","b@example.test"],"organizations":["*"],"uris":[` + tenantURI + `]`, warn: true},
		{name: "two tenant uris", field: "uris",
			lists: `"dnsnames":["*"],"emails":["*"],"organizations":["*"],"uris":[` + tenantURI + `,"spiffe://example.test/tenant/u/agent/*"]`, warn: true},
		{name: "two dns names", field: "dnsnames",
			lists: `"dnsnames":["a.example.test","b.example.test"],"emails":["*"],"organizations":["*"],"uris":[` + tenantURI + `]`, warn: true},
		{name: "two organizations", field: "organizations",
			lists: `"dnsnames":["*"],"emails":["*"],"organizations":["A","B"],"uris":[` + tenantURI + `]`, warn: true},
		{name: "a star anywhere allows all, so the list is not AND", field: "emails",
			lists: `"dnsnames":["*"],"emails":["a@example.test","*"],"organizations":["*"],"uris":[` + tenantURI + `]`},
		{name: "empty entries are dropped before counting", field: "emails",
			lists: `"dnsnames":["*"],"emails":["a@example.test",""],"organizations":["*"],"uris":[` + tenantURI + `]`},
		{name: "one glob entry", field: "emails",
			lists: `"dnsnames":["*"],"emails":["*@example.test"],"organizations":["*"],"uris":[` + tenantURI + `]`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fixture := `{
				"expires":"2030-01-01T00:00:00Z",
				"roots":{"rootA":{"certificate":"Zm9v"}},
				"steps":{"build":{"name":"build",
					"functionaries":[{"type":"root","certConstraint":{"roots":["rootA"],"commonname":"*",` + tc.lists + `}}],
					"attestations":[{"type":"test"}]}}
			}`
			result := validateRaw(t, fixture)
			if !result.Valid {
				t.Fatalf("a dead functionary is a warning, never an error; errors=%v", result.Errors)
			}
			var got []string
			for _, w := range result.Warnings {
				if strings.Contains(w, "certConstraint."+tc.field+" lists") {
					got = append(got, w)
				}
			}
			if !tc.warn {
				if len(got) > 0 {
					t.Fatalf("unexpected AND warning: %v", got)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("want one AND warning naming certConstraint.%s; warnings=%v", tc.field, result.Warnings)
			}
			for _, want := range []string{"Step 'build', functionary 0", "distinct", "one functionary per"} {
				if !strings.Contains(got[0], want) {
					t.Fatalf("warning %q does not say %q", got[0], want)
				}
			}
		})
	}
}
