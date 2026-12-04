// jade:ring local
// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/archivista"
	"github.com/aflock-ai/rookery/attestation/credguard"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/cleartexttest"
	"github.com/aflock-ai/rookery/cilock/internal/jfrogevd"
	"github.com/aflock-ai/rookery/cilock/internal/nodesigner"
	"github.com/aflock-ai/rookery/cilock/internal/options"
)

// bearerEntryPoints is every place cilock attaches a credential to a request,
// each driven with the canary bearer against base. A new bearer site belongs
// here; the transport guard covers it either way, and this table is what
// proves that.
var bearerEntryPoints = []struct {
	name string
	send func(t *testing.T, ctx context.Context, base string)
}{
	{"policy push with a jctl context (#24994)", sendPolicyPushWithJctlContext},
	{"archivista client WithHeaders (policy push, from-commit, nodesigner, --archivista-token-path)", func(_ *testing.T, ctx context.Context, base string) {
		h := http.Header{}
		h.Set("Authorization", "Bearer "+cleartexttest.Bearer)
		_, _ = archivista.New(base, archivista.WithHeaders(h)).Download(ctx, "0000")
	}},
	{"archivista client WithAuthTokenSource", func(_ *testing.T, ctx context.Context, base string) {
		_, _ = archivista.New(base, archivista.WithAuthTokenSource(func() (string, error) { return cleartexttest.Bearer, nil })).Store(ctx, canaryEnvelope())
	}},
	{"archivista client WithRootCAs clone", func(_ *testing.T, ctx context.Context, base string) {
		h := http.Header{}
		h.Set("Authorization", "Bearer "+cleartexttest.Bearer)
		pool := http.DefaultTransport.(*http.Transport).TLSClientConfig.RootCAs
		_, _ = archivista.New(base, archivista.WithHeaders(h), archivista.WithRootCAs(pool)).Store(ctx, canaryEnvelope())
	}},
	{"nodesigner.ArchivistaUpload", func(_ *testing.T, ctx context.Context, base string) {
		_, _ = nodesigner.ArchivistaUpload(base)(ctx, cleartexttest.Bearer, canaryEnvelope())
	}},
	{"policy push uploader (newArchivistaUploader)", func(_ *testing.T, ctx context.Context, base string) {
		_, _ = newArchivistaUploader(base, cleartexttest.Bearer).Store(ctx, canaryEnvelope())
	}},
	{"policy from-commit fetcher (newCommitFetcher)", func(_ *testing.T, ctx context.Context, base string) {
		_, _ = newCommitFetcher(base, cleartexttest.Bearer).SearchGitoidsBySubjects(ctx, []string{"sha256:00"}, nil)
	}},
	{"build platformCall", func(_ *testing.T, _ context.Context, base string) {
		_, _ = platformCall(http.MethodPost, base, cleartexttest.Bearer, "/api/pushgate/build-policy/evaluate", []byte("{}"), 5*time.Second, 1<<20)
	}},
	{"goal call", func(_ *testing.T, _ context.Context, base string) {
		_ = goalCall(io.Discard, goalTarget{base: base, bearer: cleartexttest.Bearer}, http.MethodGet, "/api/goal/next", nil, false)
	}},
	{"logout self-revoke", func(_ *testing.T, _ context.Context, base string) {
		_ = selfRevoke(base, cleartexttest.Bearer)
	}},
	{"policy assignment read", func(_ *testing.T, ctx context.Context, base string) {
		_, _ = newGateAssignmentReader(base, "o/r", cleartexttest.Bearer, http.DefaultClient).read(ctx)
	}},
	{"policy publish", func(_ *testing.T, ctx context.Context, base string) {
		_, _ = postPolicyPublish(ctx, base, cleartexttest.Bearer, json.RawMessage(`{}`), "{}", "")
	}},
	{"policy publish agent ceremony", func(_ *testing.T, ctx context.Context, base string) {
		_, _, _ = ceremonyCall(ctx, http.MethodGet, base, "/api/ceremony/x", cleartexttest.Bearer, nil)
	}},
	{"policy draft hydration", func(_ *testing.T, ctx context.Context, base string) {
		_, _ = hydratePolicySource(ctx, &policySession{platformURL: base, cred: &auth.Credential{Token: cleartexttest.Bearer}}, "dt", "{}")
	}},
	{"verify node registration read", func(_ *testing.T, ctx context.Context, base string) {
		_, _, _ = nodeRegistrationGET(base, cleartexttest.Bearer)(ctx, "t", "k")
	}},
	{"pushgate status (basic auth)", func(_ *testing.T, ctx context.Context, base string) {
		_, _ = fetchPushgateStatus(ctx, base+"/status", "agent", cleartexttest.Bearer, "refs/heads/x", "0000")
	}},
	{"options.PolicyClient GraphQL", func(_ *testing.T, ctx context.Context, base string) {
		_, _ = (&options.PolicyClient{GraphQLURL: base + "/query", Token: cleartexttest.Bearer}).ResolveDsseIDByGitoid(ctx, "0000")
	}},
	{"options.CreateOIDCCredential", func(_ *testing.T, ctx context.Context, base string) {
		_, _ = options.CreateOIDCCredential(ctx, base+"/query", cleartexttest.Bearer, &options.ResolvedTrust{Name: "n"})
	}},
	{"auth sign-token exchange", func(_ *testing.T, _ context.Context, base string) {
		_, _ = auth.ExchangeSignTokenResult(base, cleartexttest.Bearer)
	}},
	{"auth ambient workflow login (ACTIONS_ID_TOKEN_REQUEST_URL)", func(t *testing.T, _ context.Context, base string) {
		t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", base+"/token")
		t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", cleartexttest.Bearer)
		_, _ = auth.AmbientWorkflowLogin("https://platform.invalid", "aud", "")
	}},
	{"jfrog evidence client", func(_ *testing.T, ctx context.Context, base string) {
		_ = jfrogevd.Client{URL: base, Token: cleartexttest.Bearer}.RegisterKey(ctx, "alias", "pem")
	}},
}

// TestNoBearerReachesCleartext is the universal for #24994: no entry point
// that attaches a credential hands it to an http:// host that is not loopback,
// whether named directly or reached by a redirect from https.
func TestNoBearerReachesCleartext(t *testing.T) {
	for _, mode := range cleartexttest.Modes {
		for _, ep := range bearerEntryPoints {
			t.Run(mode.String()+"/"+ep.name, func(t *testing.T) {
				rig := cleartexttest.New(t)
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				ep.send(t, ctx, rig.Base(mode))
				if leaked := rig.Leaked(); len(leaked) > 0 {
					t.Fatalf("the cleartext listener received a credential: %q", leaked)
				}
				if mode == cleartexttest.Redirect && rig.Redirected() == 0 {
					t.Fatal("the https redirector was never reached, so the redirect hop went untested")
				}
			})
		}
	}
}

// TestCilockTransportRefusesCleartextCredential holds the production wiring:
// the transport the cilock process uses, and any clone of it, refuses an
// Authorization header to http:// on a host that is not loopback before it
// dials anything.
func TestCilockTransportRefusesCleartextCredential(t *testing.T) {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		t.Fatalf("http.DefaultTransport is %T, want *http.Transport (clones of it must inherit the guard)", http.DefaultTransport)
	}
	for name, rt := range map[string]http.RoundTripper{"DefaultTransport": base, "a clone": base.Clone()} {
		req, err := http.NewRequest(http.MethodGet, "http://plain.example.test/", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+cleartexttest.Bearer)
		resp, err := rt.RoundTrip(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, credguard.ErrCleartextCredential) {
			t.Errorf("%s: err = %v, want ErrCleartextCredential", name, err)
		}
	}
}

func canaryEnvelope() dsse.Envelope {
	return dsse.Envelope{PayloadType: "application/vnd.in-toto+json", Payload: []byte("{}"), Signatures: []dsse.Signature{{KeyID: "k", Signature: []byte("s")}}}
}

// sendPolicyPushWithJctlContext is the path #24994 traced from code: a jctl
// context saved for an http:// platform, and `cilock policy push` against it.
func sendPolicyPushWithJctlContext(t *testing.T, _ context.Context, base string) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	if err := os.MkdirAll(filepath.Join(home, ".jctl"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := "current_context: appliance\ncontexts:\n  appliance:\n    judgeURL: " + base + "\n    token: " + cleartexttest.Bearer + "\n    tenant_id: t1\n"
	if err := os.WriteFile(filepath.Join(home, ".jctl", "config.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if cred, err := auth.Lookup(base); err != nil || cred == nil || cred.Token != cleartexttest.Bearer {
		t.Fatalf("the jctl context did not resolve as the session (cred=%v err=%v): the test would prove nothing", cred, err)
	}
	env, _ := json.Marshal(canaryEnvelope())
	file := filepath.Join(home, "policy.signed.json")
	if err := os.WriteFile(file, env, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := PolicyPushCmd()
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"--file", file, "--definition", "d", "--tag", "v1", "--platform-url", base})
	_ = cmd.Execute()
}
