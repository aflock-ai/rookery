// jade:ring local

// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
)

const canSignPlatform = "https://platform.example.com"

// stubCanSign replaces the platform check and counts the calls.
func stubCanSign(t *testing.T, res auth.SignCheckResult, err error) *int {
	t.Helper()
	saved := doctorCheckSign
	t.Cleanup(func() { doctorCheckSign = saved })
	calls := 0
	doctorCheckSign = func(platformURL, token string) (auth.SignCheckResult, error) {
		calls++
		if platformURL != canSignPlatform || token != "abc" {
			t.Errorf("checked %q with %q, want the session's own platform and bearer", platformURL, token)
		}
		return res, err
	}
	return &calls
}

func humanSession() *auth.Credential {
	return &auth.Credential{Token: "abc", TenantName: "acme", ExpiresAt: time.Now().Add(time.Hour)}
}

func canSignReport(cred *auth.Credential, agent *auth.AgentCredential) *DoctorReport {
	r := &DoctorReport{OK: true}
	checkIdentity(r, canSignPlatform, cred, agent, false, "", nil, canSignPlatform+"/archivista", canSignPlatform+"/archivista")
	return r
}

// #25015: an AAL1 credential on a tenant that requires AAL2 used to read as
// "sane to attest", and the next run failed with "failed to load any signers".
func TestDoctorCanSignFailsAnAAL1SessionOnAnAAL2Tenant(t *testing.T) {
	refusal := fmt.Errorf("%w: signing requires a passkey session (AAL2).\n\nStep up here: %s/self-service/login/browser?aal=aal2&refresh=true",
		auth.ErrSignTokenRefused, canSignPlatform)
	stubCanSign(t, auth.SignCheckResult{}, refusal)
	r := canSignReport(humanSession(), nil)
	c := findCheck(r, checkNameCanSign)
	if c == nil || c.Status != doctorFail {
		t.Fatalf("a refused session must fail can-sign, got %#v", c)
	}
	if r.OK {
		t.Error("the rollup must not read sane to attest")
	}
	if !strings.Contains(c.Detail, "passkey session (AAL2)") || !strings.Contains(c.Detail, "aal=aal2") {
		t.Errorf("the platform's remediation and step-up URL must reach the human: %q", c.Detail)
	}
}

func TestDoctorCanSignPassesAnAdmittedSession(t *testing.T) {
	stubCanSign(t, auth.SignCheckResult{Email: "a@acme.com", AssuranceLevel: "aal2"}, nil)
	c := findCheck(canSignReport(humanSession(), nil), checkNameCanSign)
	if c == nil || c.Status != doctorPass {
		t.Fatalf("an admitted session passes can-sign, got %#v", c)
	}
	if !strings.Contains(c.Detail, "a@acme.com") || !strings.Contains(c.Detail, "aal2") {
		t.Errorf("name who signs and at what level: %q", c.Detail)
	}
}

// FAIL CLOSED: a requirement doctor could not read is not permission.
func TestDoctorCanSignFailsClosedWhenItCannotAsk(t *testing.T) {
	stubCanSign(t, auth.SignCheckResult{}, errors.New("sign-token check returned 404: not found"))
	r := canSignReport(humanSession(), nil)
	c := findCheck(r, checkNameCanSign)
	if c == nil || c.Status != doctorFail {
		t.Fatalf("an unreadable requirement must fail, got %#v", c)
	}
	if c.Hint == "" {
		t.Error("say what to do about it")
	}
}

// An enrolled agent signs in place of the human, and an expired session signs
// nothing: neither is asked about, and neither is called a pass.
func TestDoctorCanSignSkipsIdentitiesThatDoNotUseTheHumanDoor(t *testing.T) {
	calls := stubCanSign(t, auth.SignCheckResult{Email: "x", AssuranceLevel: "aal2"}, nil)
	expired := humanSession()
	expired.ExpiresAt = time.Now().Add(-time.Hour)
	for name, r := range map[string]*DoctorReport{
		"agent enrolled":  canSignReport(humanSession(), &auth.AgentCredential{TenantID: "t", AgentID: "a"}),
		"expired session": canSignReport(expired, nil),
	} {
		if c := findCheck(r, checkNameCanSign); c == nil || c.Status != doctorSkip {
			t.Errorf("%s: want a can-sign skip, got %#v", name, c)
		}
	}
	if *calls != 0 {
		t.Errorf("doctor asked the human signing door %d times for identities that do not use it", *calls)
	}
}
