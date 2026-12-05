// Copyright 2025 The Aflock Authors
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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Resolver resolves an OCI reference to its content digest via the registry's
// HEAD /v2/<repo>/manifests/<tag> endpoint, including the standard bearer
// token challenge handshake.
//
// The zero value resolves anonymously through http.DefaultClient against the
// reference's host as parsed. Override HTTPClient to plumb a test transport;
// HostOverride remaps parsed hosts to an httptest server address.
type Resolver struct {
	HTTPClient *http.Client

	// HostOverride maps the parsed Reference.Host to a substitute base
	// authority (e.g. "127.0.0.1:54321") used to construct the registry
	// URL. Hits an httptest.Server in tests; in production it stays empty.
	HostOverride map[string]string
}

// manifestAccept — the resolver advertises support for image and list
// manifest types so registries return the right Docker-Content-Digest for
// multi-arch refs (the index digest, not a per-arch image digest).
var manifestAccept = []string{
	"application/vnd.oci.image.index.v1+json",
	"application/vnd.oci.image.manifest.v1+json",
	"application/vnd.docker.distribution.manifest.list.v2+json",
	"application/vnd.docker.distribution.manifest.v2+json",
}

// Resolve parses the reference and, if it's not already pinned to a digest,
// issues HEAD requests against the registry's manifest endpoint to find one.
func (r *Resolver) Resolve(reference string) (string, error) {
	ref, err := Parse(reference)
	if err != nil {
		return "", err
	}
	if ref.Digest != "" {
		return ref.Digest, nil
	}

	client := r.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}

	// Try the call with no auth first. If we get 401, follow the
	// WWW-Authenticate challenge to a token endpoint and retry once.
	manifestURL, _ := r.manifestURL(ref, ref.Identifier())

	resp, err := r.head(client, manifestURL, "")
	if err != nil {
		return "", err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		token, terr := r.fetchToken(context.Background(), client, resp.Header.Get("WWW-Authenticate"), "")
		_ = resp.Body.Close()
		if terr != nil {
			return "", fmt.Errorf("bearer challenge for %s: %w", reference, terr)
		}
		resp, err = r.head(client, manifestURL, "Bearer "+token)
		if err != nil {
			return "", err
		}
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("registry returned %d for %s", resp.StatusCode, reference)
	}
	digest := resp.Header.Get("Docker-Content-Digest")
	if digest == "" {
		return "", fmt.Errorf("registry response for %s missing Docker-Content-Digest header", reference)
	}
	return digest, nil
}

func (r *Resolver) head(client *http.Client, url, auth string) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodHead, url, http.NoBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", strings.Join(manifestAccept, ","))
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	return client.Do(req)
}

// fetchToken parses a WWW-Authenticate challenge of the form
//
//	Bearer realm="https://auth.example/token",service="registry",scope="repository:foo:pull"
//
// and fetches a bearer token from the realm endpoint, sending auth (a Basic
// login, or "" for an anonymous token) as the Authorization header.
func (r *Resolver) fetchToken(ctx context.Context, client *http.Client, challenge, auth string) (string, error) {
	scheme, params, err := parseChallenge(challenge)
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(scheme, "Bearer") {
		return "", fmt.Errorf("unsupported auth scheme %q", scheme)
	}
	realm := params["realm"]
	if realm == "" {
		return "", errors.New("bearer challenge missing realm")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, tokenURL(realm, params), http.NoBody)
	if err != nil {
		return "", err
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", &FetchError{ReasonRegistryError, err}
	}
	defer func() { _ = resp.Body.Close() }()
	if ferr := tokenStatusError(resp.StatusCode); ferr != nil {
		return "", ferr
	}
	return decodeToken(io.LimitReader(resp.Body, maxTokenResponse))
}

// tokenStatusError is the fetch error a token endpoint's status means, or nil
// for a 2xx: a refused login is unauthorized, anything else is the token
// service failing (registry-error). The body is never read into the error:
// the request carried the registry login, and an endpoint that echoes it would
// put the secret in the log.
func tokenStatusError(code int) *FetchError {
	switch {
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return &FetchError{ReasonUnauthorized, fmt.Errorf("token endpoint returned %d", code)}
	case code < 200 || code >= 300:
		return &FetchError{ReasonRegistryError, fmt.Errorf("token endpoint returned %d", code)}
	}
	return nil
}

// maxTokenResponse bounds a token endpoint's answer, as refreshToken does: a
// realm that streams without end must not exhaust the runner's memory.
const maxTokenResponse = 1 << 20

// tokenURL is the realm with the challenge's service and scope as query
// parameters.
func tokenURL(realm string, params map[string]string) string {
	q := url.Values{}
	for _, k := range []string{"service", "scope"} {
		if v := params[k]; v != "" {
			q.Add(k, v)
		}
	}
	encoded := q.Encode()
	switch {
	case encoded == "":
		return realm
	case strings.Contains(realm, "?"):
		return realm + "&" + encoded
	default:
		return realm + "?" + encoded
	}
}

// decodeToken reads a token endpoint's JSON answer: token, else access_token.
func decodeToken(r io.Reader) (string, error) {
	var body struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(r).Decode(&body); err != nil {
		return "", fmt.Errorf("decode token response: %w", err)
	}
	if body.Token != "" {
		return body.Token, nil
	}
	if body.AccessToken != "" {
		return body.AccessToken, nil
	}
	return "", errors.New("token response had neither 'token' nor 'access_token'")
}

// parseChallenge cracks open a single WWW-Authenticate header value. It
// handles the realm/service/scope keys we care about; unknown keys are
// passed through.
func parseChallenge(h string) (string, map[string]string, error) {
	h = strings.TrimSpace(h)
	if h == "" {
		return "", nil, errors.New("empty challenge")
	}
	scheme, rest, ok := strings.Cut(h, " ")
	if !ok {
		return "", nil, fmt.Errorf("challenge missing space-delimited params: %q", h)
	}
	params := map[string]string{}
	for _, kv := range splitCommaOutsideQuotes(rest) {
		k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		v = strings.Trim(v, `"`)
		params[strings.TrimSpace(k)] = v
	}
	return scheme, params, nil
}

// splitCommaOutsideQuotes splits "a=\"x,y\",b=z" into [a="x,y", b=z].
func splitCommaOutsideQuotes(s string) []string {
	var out []string
	depth := 0
	start := 0
	for i, r := range s {
		switch r {
		case '"':
			depth ^= 1
		case ',':
			if depth == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	out = append(out, s[start:])
	return out
}

// URL schemes a registry or token realm is reached over.
const (
	schemeHTTPS = "https"
	schemeHTTP  = "http"
)

// manifestURL is the URL of repository ref's manifest named by identifier (a
// tag or digest), at the host HostOverride maps ref.Host to; plain is true
// when that host is reached over http (a loopback test registry).
func (r *Resolver) manifestURL(ref Reference, identifier string) (u string, plain bool) {
	host := ref.Host
	if override, ok := r.HostOverride[host]; ok {
		host = override
	}
	scheme := schemeHTTPS
	if isPlainHTTPHost(host) {
		scheme = schemeHTTP
	}
	return fmt.Sprintf("%s://%s/v2/%s/manifests/%s", scheme, host, ref.Repo, identifier), scheme == schemeHTTP
}

// isPlainHTTPHost returns true for hosts that should be reached over HTTP
// rather than HTTPS. Used so httptest servers (with their bound ports) and
// localhost dev registries work in tests.
func isPlainHTTPHost(host string) bool {
	if host == "" {
		return false
	}
	// Anything pointing at 127.0.0.1 or localhost with a port is dev/test.
	if strings.HasPrefix(host, "127.0.0.1") || strings.HasPrefix(host, "localhost") {
		return true
	}
	return false
}
