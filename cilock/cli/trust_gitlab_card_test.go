// jade:ring local

// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"bytes"
	"strings"
	"testing"
)

// After `cilock trust gitlab`, the remaining step (registering the GitLab
// instance as the project's keyless signer) can only be done by a person with
// a passkey in the platform (jenkins-tenant-issuer.md section 3.1(2)), so the
// CLI ends by linking to the card with the host and project filled in.
func TestGitLabCardLink(t *testing.T) {
	// The link names the tenant the trust was made in: the card prefills only
	// for that organization, so it never sets up the project in another one.
	got := gitLabCardLink("https://judge.courts.example/", "tenant-1", "gitlab", "4242", "https://gitlab.courts.example")
	want := "https://judge.courts.example/settings/connectors?gitlabHost=https%3A%2F%2Fgitlab.courts.example&gitlabProject=4242&tab=integrations&tenant=tenant-1"
	if got != want {
		t.Fatalf("link:\n got %s\nwant %s", got, want)
	}
	for _, c := range []struct{ tenant, provider, slug, issuer string }{
		{"tenant-1", "github", "acme/app", "https://token.actions.githubusercontent.com"},
		{"tenant-1", "", "", "https://oidc.corp.example"},
		{"tenant-1", "gitlab", "4242", ""},
		{"", "gitlab", "4242", "https://gitlab.courts.example"},
	} {
		if l := gitLabCardLink("https://judge.courts.example", c.tenant, c.provider, c.slug, c.issuer); l != "" {
			t.Errorf("%+v: want no link, got %s", c, l)
		}
	}
}

func TestPrintGitLabNextStep(t *testing.T) {
	var out bytes.Buffer
	printGitLabNextStep(&out, "https://judge.courts.example", "tenant-1", "gitlab", "4242", "https://gitlab.courts.example")
	s := out.String()
	if !strings.Contains(s, "passkey") || !strings.Contains(s, "gitlabProject=4242") || !strings.Contains(s, "tenant=tenant-1") {
		t.Fatalf("next step line missing the passkey note or the link: %q", s)
	}
	out.Reset()
	printGitLabNextStep(&out, "https://judge.courts.example", "tenant-1", "github", "acme/app", "https://token.actions.githubusercontent.com")
	if out.Len() != 0 {
		t.Fatalf("a GitHub trust prints no GitLab step, got %q", out.String())
	}
}
