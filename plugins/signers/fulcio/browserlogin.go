// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package fulcio

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/pkg/browser"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/oauthflow"
	"golang.org/x/oauth2"
)

// HumanBrowserLoginWait is how long `cilock --human` waits for the browser
// sign-in to come back. It matches the platform issuer's pendingLoginTTL
// (subtrees/fulcio/pkg/oidcserver/stepup.go, = authCodeTTL in token.go): the
// issuer holds a login through the passkey step-up for that long, so waiting
// less abandons logins the platform would still complete.
const HumanBrowserLoginWait = 5 * time.Minute

// BrowserLoginTokenGetter is sigstore's interactive OIDC flow (PKCE, state,
// nonce, localhost callback) with two differences: the callback wait is Wait
// rather than sigstore's fixed 120 s, and there is no out-of-band fallback.
// sigstore falls back to an "Enter verification code" prompt with a urn:
// redirect the platform issuer refuses, so a run that reached it hung on
// stdin. Here a timeout is an error that says what happened.
type BrowserLoginTokenGetter struct {
	HTMLPage string
	Wait     time.Duration
	// LoginHint, when set, is sent as the OIDC login_hint parameter.
	LoginHint string
	// Output receives the URL to open; nil means stderr.
	Output io.Writer

	openBrowser func(string) error
}

// GetIDToken implements oauthflow.TokenGetter.
func (g *BrowserLoginTokenGetter) GetIDToken(p *oidc.Provider, cfg oauth2.Config) (*oauthflow.OIDCIDToken, error) {
	out := g.Output
	if out == nil {
		out = os.Stderr
	}
	open := g.openBrowser
	if open == nil {
		open = browser.OpenURL
	}

	state := cryptoutils.GenerateRandomURLSafeString(128)
	nonce := cryptoutils.GenerateRandomURLSafeString(128)

	cb, err := listenForCallback(state, g.HTMLPage, cfg.RedirectURL)
	if err != nil {
		return nil, fmt.Errorf("starting redirect listener: %w", err)
	}
	defer cb.close()
	cfg.RedirectURL = cb.url

	pkce, err := oauthflow.NewPKCE(p)
	if err != nil {
		return nil, err
	}
	opts := append(pkce.AuthURLOpts(), oauth2.AccessTypeOnline, oidc.Nonce(nonce))
	if g.LoginHint != "" {
		opts = append(opts, oauth2.SetAuthURLParam("login_hint", g.LoginHint))
	}
	authURL := cfg.AuthCodeURL(state, opts...)

	if err := open(authURL); err != nil {
		_, _ = fmt.Fprintf(out, "Could not open a browser (%v). Open this URL on this machine to sign in:\n%s\n", err, authURL)
	} else {
		_, _ = fmt.Fprintf(out, "Your browser will now be opened to:\n%s\n", authURL)
	}

	timer := time.NewTimer(g.Wait)
	defer timer.Stop()
	var code string
	select {
	case code = <-cb.code:
	case err := <-cb.err:
		return nil, err
	case <-timer.C:
		return nil, fmt.Errorf("the browser sign-in was not finished within %s; nothing was signed. Run the command again.", g.Wait) //nolint:staticcheck // ST1005: a sentence the person reads, so it ends like one
	}

	return redeem(p, cfg, code, pkce, nonce)
}

// redeem exchanges the code (with the PKCE verifier) and checks the id_token
// the way sigstore's interactive flow does: issuer signature and audience,
// the nonce this login sent, and the access-token hash when present.
func redeem(p *oidc.Provider, cfg oauth2.Config, code string, pkce *oauthflow.PKCE, nonce string) (*oauthflow.OIDCIDToken, error) {
	token, err := cfg.Exchange(context.Background(), code, append(pkce.TokenURLOpts(), oidc.Nonce(nonce))...)
	if err != nil {
		return nil, err
	}
	rawID, ok := token.Extra("id_token").(string)
	if !ok {
		return nil, errors.New("id_token not present")
	}
	idToken, err := p.Verifier(&oidc.Config{ClientID: cfg.ClientID}).Verify(context.Background(), rawID)
	if err != nil {
		return nil, err
	}
	if idToken.Nonce != nonce {
		return nil, errors.New("nonce does not match value sent")
	}
	if idToken.AccessTokenHash != "" {
		if err := idToken.VerifyAccessToken(token.AccessToken); err != nil {
			return nil, err
		}
	}
	subject, err := oauthflow.SubjectFromToken(idToken)
	if err != nil {
		return nil, err
	}
	return &oauthflow.OIDCIDToken{RawString: rawID, Subject: subject}, nil
}

type callbackListener struct {
	url  string
	code chan string
	err  chan error
	srv  *http.Server
}

// close shuts the listener down without cutting off the page the callback is
// still writing.
func (c *callbackListener) close() {
	go func() { _ = c.srv.Shutdown(context.Background()) }()
}

// fail records the first error; later ones are dropped, never blocking.
func (c *callbackListener) fail(err error) {
	select {
	case c.err <- err:
	default:
	}
}

// handle serves the callback: the wrong state is refused and the wait goes
// on; the right state delivers the issuer's error or the code, once.
func (c *callbackListener) handle(state, htmlPage string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("state") != state {
			http.Error(w, "invalid state", http.StatusBadRequest)
			return
		}
		if e := q.Get("error"); e != "" {
			c.fail(fmt.Errorf("the sign-in was refused: %s: %s", e, q.Get("error_description")))
			http.Error(w, "sign-in refused", http.StatusBadRequest)
			return
		}
		select {
		case c.code <- q.Get("code"):
		default:
		}
		_, _ = fmt.Fprint(w, htmlPage)
	}
}

// listenForCallback serves the redirect URI (an ephemeral localhost port when
// redirectURL is empty). A request with the wrong state is refused and the
// wait goes on, so a stray or forged request cannot end the login. The first
// request with the right state ends it: its code, or the issuer's error.
func listenForCallback(state, htmlPage, redirectURL string) (*callbackListener, error) {
	u := &url.URL{Scheme: "http", Host: "localhost:0", Path: "/auth/callback"}
	if redirectURL != "" {
		var err error
		if u, err = url.Parse(redirectURL); err != nil {
			return nil, err
		}
	}
	ln, err := net.Listen("tcp", u.Host)
	if err != nil {
		return nil, err
	}
	// Port 0 (the default, and what --signer-fulcio-oidc-redirect-url
	// documents) asks for an ephemeral port: advertise the one bound, or the
	// issuer redirects the browser to a port nothing listens on.
	if u.Port() == "0" {
		addr, ok := ln.Addr().(*net.TCPAddr)
		if !ok {
			_ = ln.Close()
			return nil, errors.New("listener addr is not TCPAddr")
		}
		u.Host = net.JoinHostPort(u.Hostname(), strconv.Itoa(addr.Port))
	}

	c := &callbackListener{url: u.String(), code: make(chan string, 1), err: make(chan error, 1)}
	mux := http.NewServeMux()
	mux.HandleFunc(u.Path, c.handle(state, htmlPage))
	c.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 2 * time.Second}
	go func() {
		if err := c.srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			c.fail(err)
		}
	}()
	return c, nil
}
