// Copyright 2026 TestifySec, Inc.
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

package ociref

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// MaxManifestSize is the OCI distribution spec's manifest ceiling ("registries
// MAY reject a manifest of any size greater than 4 MiB"). A body larger than
// this is not a manifest and is never read past it.
const MaxManifestSize = 4 << 20

// Reasons a manifest could not be fetched. Each is a fixed code a record can
// carry; the error text beside it is for the log only.
const (
	ReasonUnauthorized  = "unauthorized"
	ReasonNotFound      = "not-found"
	ReasonRegistryError = "registry-error"
	ReasonOversize      = "oversize"
)

// FetchError is a failed fetch with its reason code.
type FetchError struct {
	Reason string
	Err    error
}

func (e *FetchError) Error() string { return e.Reason + ": " + e.Err.Error() }
func (e *FetchError) Unwrap() error { return e.Err }

// Credential is a registry login: a username and secret, sent as HTTP Basic
// to the registry or to its token endpoint, or an identity token (Docker's
// identitytoken, a credential helper's "<token>" user), exchanged at the token
// endpoint as an OAuth2 refresh token.
type Credential struct {
	Username, Secret string
	IdentityToken    string
}

func (c *Credential) basic() string {
	if c == nil || c.IdentityToken != "" || (c.Username == "" && c.Secret == "") {
		return ""
	}
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(c.Username+":"+c.Secret))
}

// FetchManifest returns the bytes the registry serves for ref's digest, read
// up to MaxManifestSize. It does not check them against the digest; the caller
// does, on the bytes it keeps. An anonymous request comes first; a 401 is
// answered once, by the Bearer token handshake (with cred, when given, as Basic
// to the token endpoint) or, for a Basic challenge, with cred itself.
//
// It follows no redirect, for the manifest or the token: a registry serves a
// manifest itself, and a redirect would send the request, and any login, to a
// host the caller never chose. A token realm must be https, unless the
// registry itself is a plain-http loopback one (a test registry).
func (r *Resolver) FetchManifest(ctx context.Context, ref Reference, cred *Credential) ([]byte, error) {
	if ref.Digest == "" {
		return nil, errors.New("reference has no digest")
	}
	base := r.HTTPClient
	if base == nil {
		base = http.DefaultClient
	}
	noRedirect := *base
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client := &noRedirect
	u, plain := r.manifestURL(ref, ref.Digest)

	resp, err := r.get(ctx, client, u, "")
	if err != nil {
		return nil, &FetchError{ReasonRegistryError, err}
	}
	if resp.StatusCode == http.StatusUnauthorized {
		challenge := resp.Header.Get("WWW-Authenticate")
		_ = resp.Body.Close()
		auth, aerr := r.answer(ctx, client, challenge, cred, ref.Host, plain)
		if aerr != nil {
			return nil, challengeError(aerr)
		}
		if resp, err = r.get(ctx, client, u, auth); err != nil {
			return nil, &FetchError{ReasonRegistryError, err}
		}
	}
	defer func() { _ = resp.Body.Close() }()
	if ferr := statusError(resp.StatusCode); ferr != nil {
		return nil, ferr
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxManifestSize+1))
	if err != nil {
		return nil, &FetchError{ReasonRegistryError, err}
	}
	if len(body) > MaxManifestSize {
		return nil, &FetchError{ReasonOversize, fmt.Errorf("manifest over %d bytes", MaxManifestSize)}
	}
	return body, nil
}

// challengeError is the fetch error for a challenge that could not be
// answered: the token service's own failure keeps its reason (registry-error),
// anything else is unauthorized.
func challengeError(err error) *FetchError {
	var fe *FetchError
	if errors.As(err, &fe) {
		return fe
	}
	return &FetchError{ReasonUnauthorized, err}
}

// statusError is the fetch error a manifest response's status means, or nil
// for a 2xx.
func statusError(code int) *FetchError {
	switch {
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return &FetchError{ReasonUnauthorized, fmt.Errorf("registry returned %d", code)}
	case code == http.StatusNotFound:
		return &FetchError{ReasonNotFound, errors.New("registry returned 404")}
	case code < 200 || code >= 300:
		return &FetchError{ReasonRegistryError, fmt.Errorf("registry returned %d", code)}
	}
	return nil
}

// answer is the Authorization value for a 401's challenge. plainOK allows an
// http token realm, for a plain-http (loopback) registry only. A token realm
// is contacted only when it is bound to the registry (credentialRealm): a
// registry may name any host in its challenge, and following it would reach a
// host the caller never allowed, with or without the login.
func (r *Resolver) answer(ctx context.Context, client *http.Client, challenge string, cred *Credential, registryHost string, plainOK bool) (string, error) {
	scheme, _, _ := strings.Cut(strings.TrimSpace(challenge), " ")
	switch {
	case strings.EqualFold(scheme, "Bearer"):
		_, params, err := parseChallenge(challenge)
		if err != nil {
			return "", err
		}
		realm, err := url.Parse(params["realm"])
		if err != nil || (realm.Scheme != schemeHTTPS && (!plainOK || realm.Scheme != schemeHTTP || !isPlainHTTPHost(realm.Host))) {
			return "", fmt.Errorf("token realm %q is not https", params["realm"])
		}
		if !r.credentialRealm(registryHost, realm.Host) {
			return "", fmt.Errorf("token realm %q is not the registry's", realm.Host)
		}
		if cred != nil && cred.IdentityToken != "" {
			token, err := r.refreshToken(ctx, client, realm, params, cred.IdentityToken)
			if err != nil {
				return "", err
			}
			return "Bearer " + token, nil
		}
		token, err := r.fetchToken(ctx, client, challenge, cred.basic())
		if err != nil {
			return "", err
		}
		return "Bearer " + token, nil
	case strings.EqualFold(scheme, "Basic"):
		if b := cred.basic(); b != "" {
			return b, nil
		}
		return "", errors.New("registry wants a username and password and none is configured")
	}
	return "", fmt.Errorf("unsupported auth challenge %q", scheme)
}

// refreshToken exchanges an identity token for a registry token: the OAuth2
// refresh-token grant Docker's distribution token spec defines, a form POST
// to the realm with the challenge's service and scope.
func (r *Resolver) refreshToken(ctx context.Context, client *http.Client, realm *url.URL, params map[string]string, identity string) (string, error) {
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {identity}, "client_id": {"cilock"}}
	for _, k := range []string{"service", "scope"} {
		if v := params[k]; v != "" {
			form.Set(k, v)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, realm.String(), strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return "", &FetchError{ReasonRegistryError, err}
	}
	defer func() { _ = resp.Body.Close() }()
	if ferr := tokenStatusError(resp.StatusCode); ferr != nil {
		return "", ferr
	}
	var body struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxTokenResponse)).Decode(&body); err != nil || body.AccessToken == "" {
		return "", errors.New("token endpoint gave no access_token for the identity token")
	}
	return body.AccessToken, nil
}

// dockerHubAuth is the token service Docker Hub's registry names in its challenge.
const dockerHubAuth = "auth.docker.io"

// credentialRealm says whether the token realm at realmHost is bound to
// registryHost, so it may be contacted with the registry's login: the
// registry's own host (GHCR, Quay, ACR, Artifact Registry, Harbor) or Docker
// Hub's token service for Docker Hub. Nothing else is: another registry the
// runner may pull from is still not this registry's token service, and would
// receive this registry's login.
func (r *Resolver) credentialRealm(registryHost, realmHost string) bool {
	realmHost = strings.ToLower(realmHost)
	contacted := strings.ToLower(registryHost)
	if o, ok := r.HostOverride[registryHost]; ok {
		contacted = strings.ToLower(o) // the host the request actually went to
	}
	return realmHost == contacted || (contacted == DefaultRegistry && realmHost == dockerHubAuth)
}

func (r *Resolver) get(ctx context.Context, client *http.Client, u, auth string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, http.NoBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", strings.Join(manifestAccept, ","))
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	return client.Do(req)
}
