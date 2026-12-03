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

// Package attestclient is the node's side of judge-api's node attest doors
// (nodeevidence.PathAttestBegin and PathAttestActivate). It lives beside the
// wire types so that judge-api's handler tests drive the same bytes `cilock
// node enroll` sends, and outside nodeevidence so that the server, which
// links nodeevidence, links no client it never calls.
package attestclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

// Client talks to the platform at BaseURL for the tenant TenantID. The tenant
// goes in ?tenant_id= on both calls and never in a body: judge-api reads it
// only there and answers a request without it 404.
//
// It talks https, or http to a loopback address, and follows no redirect: one
// would replay the activation secret to a URL nothing checked.
type Client struct {
	BaseURL  string
	TenantID string
}

func (c *Client) Begin(ctx context.Context, req nodeevidence.AttestBeginRequest) (*nodeevidence.AttestBeginResponse, error) {
	var out nodeevidence.AttestBeginResponse
	if err := c.post(ctx, nodeevidence.PathAttestBegin, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) Activate(ctx context.Context, req nodeevidence.AttestActivateRequest) (*nodeevidence.AttestActivateResponse, error) {
	var out nodeevidence.AttestActivateResponse
	if err := c.post(ctx, nodeevidence.PathAttestActivate, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// URL is base + path with the tenant as the only query parameter.
func URL(base, path, tenantID string) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", fmt.Errorf("platform url: %w", err)
	}
	if ip := net.ParseIP(u.Hostname()); u.Scheme != "https" &&
		(u.Scheme != "http" || (u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()))) {
		return "", fmt.Errorf("platform url %q: https required", base)
	}
	if tenantID == "" {
		return "", errors.New("node attest: tenant id is required")
	}
	return strings.TrimRight(base, "/") + path + "?" + url.Values{nodeevidence.QueryTenantID: {tenantID}}.Encode(), nil
}

func (c *Client) post(ctx context.Context, path string, in, out any) error {
	endpoint, err := URL(c.BaseURL, path, c.TenantID)
	if err != nil {
		return err
	}
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	hc := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("POST %s: %w", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("POST %s: read: %w", path, err)
	}
	if resp.StatusCode != http.StatusOK {
		e := &StatusError{Path: path, Status: resp.Status, StatusCode: resp.StatusCode, Body: strings.TrimSpace(string(data))}
		var body struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &body) == nil {
			e.Code = body.Error
		}
		return e
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("POST %s: decode: %w", path, err)
	}
	return nil
}

// StatusError is a door's non-200 answer: its status and the error code the
// platform's {"error": code} body names ("" when the body names none). A
// caller reads Code, never the text, to decide what to do next. Error keeps
// the text callers printed before the type existed.
type StatusError struct {
	Path       string
	Status     string
	StatusCode int
	Code       string
	Body       string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("POST %s: %s: %s", e.Path, e.Status, e.Body)
}
