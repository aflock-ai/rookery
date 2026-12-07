// jade:ring local

// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/archivista"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/options"
)

// The trust-pool row (judge docs/design/planned/doctor-trust-probe.md).

const trustPlatform = "https://platform.example.com"

func probeSigner(t *testing.T) cryptoutil.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := cryptoutil.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func fileSigner(t *testing.T) doctorSigner {
	return doctorSigner{providers: map[string]struct{}{signerProviderFile: {}}, signers: []cryptoutil.Signer{probeSigner(t)}}
}

// stubTrustProbe answers state (or err) and signs a real envelope with the
// signers it was handed, so the hint reads from what doctor signed.
func stubTrustProbe(t *testing.T, state string, err error) *int {
	t.Helper()
	saved := doctorTrustProbe
	t.Cleanup(func() { doctorTrustProbe = saved })
	calls := 0
	doctorTrustProbe = func(_ context.Context, archivistaURL, bearer string, signers []cryptoutil.Signer) (string, dsse.Envelope, error) {
		calls++
		if archivistaURL != trustPlatform+"/archivista" || bearer != "abc" {
			t.Errorf("asked %q with %q, want the platform's own Archivista and the session bearer", archivistaURL, bearer)
		}
		env, serr := dsse.Sign(trustProbePayloadType, strings.NewReader(`{}`), dsse.SignWithSigners(signers...))
		if serr != nil {
			t.Fatal(serr)
		}
		return state, env, err
	}
	return &calls
}

func trustPoolRow(t *testing.T, s doctorSigner, cred *auth.Credential, target string) (*DoctorReport, *DoctorCheck) {
	t.Helper()
	r := &DoctorReport{OK: true}
	checkTrustPool(context.Background(), r, trustPlatform, s, cred, nil, target, trustPlatform+"/archivista")
	c := findCheck(r, checkNameTrustPool)
	if c == nil {
		t.Fatalf("no %s row in %#v", checkNameTrustPool, r.Checks)
	}
	return r, c
}

func TestDoctorTrustPoolPrintsEachState(t *testing.T) {
	cases := []struct {
		state, status string
		ok            bool
		hint          []string
	}{
		{archivista.UploadTrustVerified, doctorPass, true, nil},
		{archivista.UploadTrustRejected, doctorFail, false, []string{"the public key with key id ", trustPlatform + trustSourcesPage, "GENERIC_PEM"}},
		{archivista.UploadTrustUnknown, doctorFail, false, []string{"could not be read"}},
	}
	for _, tc := range cases {
		t.Run(tc.state, func(t *testing.T) {
			calls := stubTrustProbe(t, tc.state, nil)
			r, c := trustPoolRow(t, fileSigner(t), humanSession(), trustPlatform+"/archivista")
			if *calls != 1 || c.Status != tc.status || r.OK != tc.ok {
				t.Fatalf("state %s: calls=%d row=%#v ok=%v; want status %s ok %v", tc.state, *calls, c, r.OK, tc.status, tc.ok)
			}
			for _, want := range tc.hint {
				if !strings.Contains(c.Hint, want) {
					t.Errorf("state %s: hint %q lacks %q", tc.state, c.Hint, want)
				}
			}
		})
	}
}

// Once doctor asks, an answer it could not get is a fail and report.ok is
// false: a CI job gating on report.ok never proceeds without a verdict.
func TestDoctorTrustPoolFailsClosedOnNoAnswer(t *testing.T) {
	for _, err := range []error{errTrustProbeUnsupported, errors.New("connection refused")} {
		stubTrustProbe(t, archivista.UploadTrustVerified, err)
		r, c := trustPoolRow(t, fileSigner(t), humanSession(), trustPlatform+"/archivista")
		if c.Status != doctorFail || r.OK || !strings.Contains(c.Detail, err.Error()) {
			t.Errorf("%v: row %#v ok=%v; want a fail naming the error", err, c, r.OK)
		}
	}
}

// Fulcio named beside a key does not hide the key: the key is still asked
// about, and a key that will not load still fails.
func TestDoctorTrustPoolAsksAboutAKeyBesideKeyless(t *testing.T) {
	calls := stubTrustProbe(t, archivista.UploadTrustRejected, nil)
	mixed := fileSigner(t)
	mixed.keyless = true
	if _, c := trustPoolRow(t, mixed, humanSession(), trustPlatform+"/archivista"); c.Status != doctorFail || *calls != 1 {
		t.Errorf("file key beside fulcio: row %#v, probe calls %d; want the key probed", c, *calls)
	}
	broken := doctorSigner{providers: map[string]struct{}{signerProviderFile: {}}, keyless: true, err: errors.New("no such file")}
	if _, c := trustPoolRow(t, broken, humanSession(), trustPlatform+"/archivista"); c.Status != doctorFail || *calls != 1 {
		t.Errorf("unloadable key beside fulcio: row %#v, probe calls %d; want a fail with no probe", c, *calls)
	}
}

func TestDoctorTrustPoolSkipsWhatItCannotAsk(t *testing.T) {
	expired := humanSession()
	expired.ExpiresAt = expired.ExpiresAt.AddDate(-1, 0, 0)
	cases := map[string]struct {
		s      doctorSigner
		cred   *auth.Credential
		target string
		status string
	}{
		"no signer flags": {doctorSigner{}, humanSession(), trustPlatform + "/archivista", doctorSkip},
		"keyless":         {doctorSigner{keyless: true}, humanSession(), trustPlatform + "/archivista", doctorSkip},
		"other path":      {fileSigner(t), humanSession(), trustPlatform + "/other-archivista", doctorSkip},
		"no session":      {fileSigner(t), nil, trustPlatform + "/archivista", doctorSkip},
		"expired session": {fileSigner(t), expired, trustPlatform + "/archivista", doctorSkip},
		"other target":    {fileSigner(t), humanSession(), "https://archivista.elsewhere.example", doctorSkip},
		"unloadable key":  {doctorSigner{providers: map[string]struct{}{signerProviderFile: {}}, err: errors.New("no such file")}, humanSession(), trustPlatform + "/archivista", doctorFail},
		// A key the row would not use never fails it.
		"unloadable key, no session": {doctorSigner{providers: map[string]struct{}{signerProviderFile: {}}, err: errors.New("no such file")}, nil, trustPlatform + "/archivista", doctorSkip},
		"other query":                {fileSigner(t), humanSession(), trustPlatform + "/archivista?pool=staging", doctorSkip},
		// Another upload target is not the platform's pool, whatever signs.
		"external fulcio, other target": {doctorSigner{keyless: true, externalFulcio: "https://fulcio.corp.example"}, humanSession(), trustPlatform + "/other-archivista", doctorSkip},
		// Only the platform's own Fulcio verifies by construction.
		"external fulcio":           {doctorSigner{keyless: true, externalFulcio: "https://fulcio.corp.example"}, humanSession(), trustPlatform + "/archivista", doctorFail},
		"external fulcio and a key": {doctorSigner{providers: map[string]struct{}{signerProviderFile: {}}, keyless: true, externalFulcio: "https://fulcio.corp.example"}, humanSession(), trustPlatform + "/archivista", doctorFail},
	}
	for name, tc := range cases {
		calls := stubTrustProbe(t, archivista.UploadTrustVerified, nil)
		_, c := trustPoolRow(t, tc.s, tc.cred, tc.target)
		if c.Status != tc.status || *calls != 0 {
			t.Errorf("%s: row %#v, probe calls %d; want %s and no probe", name, c, *calls, tc.status)
		}
	}
}

// TestTrustProbeSignsTheChallengeItWasGiven drives the wire against a fake
// platform: the challenge's exact bytes are signed by the configured signer
// and the reply's state is read; anything else is an error.
func TestTrustProbeSignsTheChallengeItWasGiven(t *testing.T) {
	s := probeSigner(t)
	payload := []byte(`{"version":1,"tenant":"7a1c0b8e-0000-4000-8000-000000000001","issued_at":"2026-12-07T00:00:00Z"}`)
	reply := `{"version":1,"state":"REJECTED"}`
	missing := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer abc" || missing {
			http.NotFound(w, r)
			return
		}
		switch r.URL.Path {
		case "/archivista" + trustProbeChallengePath:
			_ = json.NewEncoder(w).Encode(map[string]any{"version": 1, "payload_type": trustProbePayloadType, "payload": payload})
		case "/archivista" + trustProbePath:
			body, _ := io.ReadAll(r.Body)
			var env dsse.Envelope
			if err := json.Unmarshal(body, &env); err != nil || env.PayloadType != trustProbePayloadType || !bytes.Equal(env.Payload, payload) {
				http.Error(w, "not the challenge", http.StatusBadRequest)
				return
			}
			v, err := s.Verifier()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := env.Verify(dsse.VerifyWithVerifiers(v)); err != nil {
				http.Error(w, "bad signature", http.StatusBadRequest)
				return
			}
			_, _ = io.WriteString(w, reply)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	state, env, err := trustProbe(context.Background(), srv.URL+"/archivista", "abc", []cryptoutil.Signer{s})
	if err != nil || state != archivista.UploadTrustRejected || len(env.Signatures) != 1 {
		t.Fatalf("state %q, %d signatures, err %v; want REJECTED from one signature", state, len(env.Signatures), err)
	}
	reply = `{"version":1,"state":"MAYBE"}`
	if _, _, err := trustProbe(context.Background(), srv.URL+"/archivista", "abc", []cryptoutil.Signer{s}); err == nil {
		t.Error("a state outside the three must be an error, never read")
	}
	reply = `{"version":2,"state":"VERIFIED"}`
	if _, _, err := trustProbe(context.Background(), srv.URL+"/archivista", "abc", []cryptoutil.Signer{s}); err == nil {
		t.Error("another version must be an error, never read")
	}
	reply = `{"version":1,"state":"VERIFIED"}` + strings.Repeat(" ", trustProbeMaxReply)
	if _, _, err := trustProbe(context.Background(), srv.URL+"/archivista", "abc", []cryptoutil.Signer{s}); err == nil {
		t.Error("a reply over the cap must be an error, whatever prefix of it parses")
	}
	missing = true
	if _, _, err := trustProbe(context.Background(), srv.URL+"/archivista", "abc", []cryptoutil.Signer{s}); !errors.Is(err, errTrustProbeUnsupported) {
		t.Errorf("a platform without the routes: %v; want errTrustProbeUnsupported", err)
	}
}

// A URL can carry a credential (userinfo, a query token); the report never
// carries a URL the user passed, and a transport error is stripped of its URL.
func TestDoctorTrustPoolReportCarriesNoURLCredential(t *testing.T) {
	const secret = "s3cretpw"
	s := doctorSigner{keyless: true, externalFulcio: "https://ci:" + secret + "@fulcio.corp.example/?token=" + secret}
	r, _ := trustPoolRow(t, s, humanSession(), trustPlatform+"/archivista")
	var out bytes.Buffer
	if err := writeDoctorJSON(&out, r); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), secret) {
		t.Errorf("the doctor report carries the Fulcio URL's credential:\n%s", out.String())
	}

	_, _, err := trustProbe(context.Background(), "http://ci:"+secret+"@127.0.0.1:1/archivista", "abc", []cryptoutil.Signer{probeSigner(t)})
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Errorf("transport error %v: want an error that names no URL", err)
	}

	// A refusal whose body echoes the request is reported by status alone.
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "echo: "+r.Header.Get("Authorization"), http.StatusBadGateway)
	}))
	defer echo.Close()
	_, _, err = trustProbe(context.Background(), echo.URL+"/archivista", secret, []cryptoutil.Signer{probeSigner(t)})
	if err == nil || strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "502") {
		t.Errorf("echoing refusal %v: want the status and no body", err)
	}
}

// The debug signer makes a fresh key every run: its REJECTED hint points at a
// persistent key, never at enrolling the throwaway one doctor signed with.
func TestDoctorTrustPoolDebugSignerHintsAPersistentKey(t *testing.T) {
	stubTrustProbe(t, archivista.UploadTrustRejected, nil)
	s := fileSigner(t)
	s.providers = map[string]struct{}{signerProviderDebug: {}}
	_, c := trustPoolRow(t, s, humanSession(), trustPlatform+"/archivista")
	if c.Status != doctorFail || !strings.Contains(c.Hint, "persistent key") || strings.Contains(c.Hint, "key id") {
		t.Errorf("debug signer: row %#v; want a fail pointing at a persistent key", c)
	}
}

// A credential store doctor could not read is not an absent session: the row
// fails and report.ok is false, with no probe and no key opened.
func TestDoctorTrustPoolFailsOnAnUnreadableCredentialStore(t *testing.T) {
	calls := stubTrustProbe(t, archivista.UploadTrustVerified, nil)
	r := &DoctorReport{OK: true}
	checkTrustPool(context.Background(), r, trustPlatform, fileSigner(t), nil, errors.New("keychain locked"), trustPlatform+"/archivista", trustPlatform+"/archivista")
	c := findCheck(r, checkNameTrustPool)
	if c == nil || c.Status != doctorFail || r.OK || *calls != 0 {
		t.Errorf("unreadable store: row %#v ok=%v calls=%d; want a fail, report.ok false, no probe", c, r.OK, *calls)
	}
}

// A redirect is never followed: another path on the same host is another
// Archivista, and its VERIFIED is not this pool's.
func TestTrustProbeFollowsNoRedirect(t *testing.T) {
	// The second Archivista under /other answers both requests correctly, so
	// only a refused redirect keeps its VERIFIED out; each request in turn is
	// the one redirected.
	for _, redirected := range []string{trustProbeChallengePath, trustProbePath} {
		other := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			path := r.URL.Path
			if strings.HasPrefix(path, "/other") {
				other++
				path = strings.TrimPrefix(path, "/other")
			} else if path == "/archivista"+redirected {
				http.Redirect(w, r, "/other"+path, http.StatusTemporaryRedirect)
				return
			}
			switch path {
			case "/archivista" + trustProbeChallengePath:
				_ = json.NewEncoder(w).Encode(map[string]any{"version": 1, "payload_type": trustProbePayloadType, "payload": []byte(`{}`)})
			case "/archivista" + trustProbePath:
				_, _ = io.WriteString(w, `{"version":1,"state":"VERIFIED"}`)
			default:
				http.NotFound(w, r)
			}
		}))
		state, _, err := trustProbe(context.Background(), srv.URL+"/archivista", "abc", []cryptoutil.Signer{probeSigner(t)})
		srv.Close()
		if err == nil || other != 0 {
			t.Errorf("redirected %s: state %q, err %v, %d request(s) reached the other Archivista; want an error and none", redirected, state, err, other)
		}
	}
}

// Another upload target skips before the credential store is read, so a
// store doctor cannot read never fails a row that does not apply.
func TestDoctorTrustPoolOtherTargetSkipsBeforeTheStore(t *testing.T) {
	calls := stubTrustProbe(t, archivista.UploadTrustVerified, nil)
	r := &DoctorReport{OK: true}
	checkTrustPool(context.Background(), r, trustPlatform, fileSigner(t), nil, errors.New("keychain locked"), "https://archivista.elsewhere.example", trustPlatform+"/archivista")
	if c := findCheck(r, checkNameTrustPool); c == nil || c.Status != doctorSkip || !r.OK || *calls != 0 {
		t.Errorf("other target, unreadable store: row %#v ok=%v calls=%d; want a skip", c, r.OK, *calls)
	}
}

// Through the CLI path: with another upload target the credential store is
// never read, no key is opened, and the skip names the target.
func TestDoctorLocalTrustPoolOtherTargetReadsNoStore(t *testing.T) {
	saved := doctorResolveCredential
	t.Cleanup(func() { doctorResolveCredential = saved })
	reads := 0
	doctorResolveCredential = func(string, auth.ResolveMode) (*auth.Resolved, error) {
		reads++
		return nil, errors.New("keychain locked")
	}
	calls := stubTrustProbe(t, archivista.UploadTrustVerified, nil)
	cmd := DoctorCmd()
	cmd.SetContext(context.Background())
	if err := cmd.ParseFlags([]string{"--signer-file-key-path", "/nonexistent/key.pem"}); err != nil {
		t.Fatal(err)
	}
	r := &DoctorReport{OK: true}
	checkLocalTrustPool(cmd, r, trustPlatform, "https://archivista.elsewhere.example", options.SignerOptions{}, options.KMSSignerProviderOptions{})
	c := findCheck(r, checkNameTrustPool)
	if c == nil || c.Status != doctorSkip || !strings.Contains(c.Detail, "upload target") || reads != 0 || *calls != 0 || !r.OK {
		t.Errorf("other target: row %#v, store reads %d, probes %d, ok=%v; want a target skip and no read", c, reads, *calls, r.OK)
	}
}
