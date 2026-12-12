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

// Package ec2imds reads what a Pushgate compute workspace needs to enroll
// from the EC2 instance metadata service: the tenant its pushgate:tenant tag
// names and its own instance id (docs/design/planned/pushgate-compute/c6c.md,
// C6-D1). IMDSv2 only: every read carries a session token, and a service that
// will not issue one is a refusal, never a fallback to unauthenticated reads.
//
// Nothing read here is trusted by the platform. The tag only says which
// tenant to ask; the platform verifies the machine's EK through that tenant's
// own role, so a false tag fails there.
package ec2imds

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/credguard"
)

// Endpoint is the IPv4 instance metadata service.
const Endpoint = "http://169.254.169.254"

// TenantTag is the instance tag the platform launches a workspace with.
const TenantTag = "pushgate:tenant"

// WorkspaceTag names the workspace row the platform launched this instance
// for. It is a hint the node polls under: the platform admits the poll only
// when that workspace's instance is the one it verified this node's EK on
// (c6d.md C6D-D2).
const WorkspaceTag = "pushgate:workspace"

const (
	tokenTTL = "60"
	maxBody  = 256
)

var (
	// ErrNoIMDSv2 means the service did not issue a session token.
	ErrNoIMDSv2 = errors.New("ec2imds: the instance metadata service issued no IMDSv2 token")
	// ErrNoTenantTag means the instance has no pushgate:tenant tag that IMDS
	// shows: the tag is missing, or the launch template leaves
	// InstanceMetadataTags disabled.
	ErrNoTenantTag = errors.New("ec2imds: no " + TenantTag + " tag in instance metadata (is InstanceMetadataTags enabled?)")

	tenantRE   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	instanceRE = regexp.MustCompile(`^i-(?:[0-9a-f]{8}|[0-9a-f]{17})$`)
)

// Identity is what the workspace tells the platform when it enrolls.
type Identity struct {
	TenantID   string // canonical lowercase UUID, from the pushgate:tenant tag
	InstanceID string // this instance's id
}

// Client reads IMDS. The zero value reads Endpoint with no proxy and no
// redirects: an ambient HTTP_PROXY must not see the metadata token.
type Client struct {
	Base string       // default Endpoint
	HTTP *http.Client // default: 2 s timeout, no proxy, no redirects
}

func (c Client) client() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{
		Timeout: 2 * time.Second,
		// The guard refuses an Authorization or Cookie header in clear (the
		// metadata token is neither); it is here so one never rides this
		// transport to the metadata address either.
		Transport: credguard.Guard(&http.Transport{Proxy: nil}),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("ec2imds: the metadata service redirected")
		},
	}
}

func (c Client) base() string {
	if c.Base != "" {
		return strings.TrimRight(c.Base, "/")
	}
	return Endpoint
}

// Read returns the instance's tenant and id, or refuses.
func (c Client) Read(ctx context.Context) (Identity, error) {
	hc := c.client()
	token, err := c.token(ctx, hc)
	if err != nil {
		return Identity{}, err
	}
	tenant, status, err := c.get(ctx, hc, token, "/latest/meta-data/tags/instance/"+TenantTag)
	if err != nil {
		return Identity{}, err
	}
	if status == http.StatusNotFound {
		return Identity{}, ErrNoTenantTag
	}
	if status != http.StatusOK {
		return Identity{}, fmt.Errorf("ec2imds: the %s tag read answered HTTP %d", TenantTag, status)
	}
	if !tenantRE.MatchString(tenant) || tenant == "00000000-0000-0000-0000-000000000000" {
		return Identity{}, fmt.Errorf("ec2imds: the %s tag is %q, not a lowercase tenant UUID", TenantTag, tenant)
	}
	id, status, err := c.get(ctx, hc, token, "/latest/meta-data/instance-id")
	if err != nil {
		return Identity{}, err
	}
	if status != http.StatusOK || !instanceRE.MatchString(id) {
		return Identity{}, fmt.Errorf("ec2imds: the instance id read answered HTTP %d with %q", status, id)
	}
	return Identity{TenantID: tenant, InstanceID: id}, nil
}

// Workspace returns the instance's pushgate:workspace tag, a canonical
// lowercase UUID, or refuses.
func (c Client) Workspace(ctx context.Context) (string, error) {
	hc := c.client()
	token, err := c.token(ctx, hc)
	if err != nil {
		return "", err
	}
	ws, status, err := c.get(ctx, hc, token, "/latest/meta-data/tags/instance/"+WorkspaceTag)
	switch {
	case err != nil:
		return "", err
	case status != http.StatusOK:
		return "", fmt.Errorf("ec2imds: the %s tag read answered HTTP %d", WorkspaceTag, status)
	case !tenantRE.MatchString(ws) || ws == "00000000-0000-0000-0000-000000000000":
		return "", fmt.Errorf("ec2imds: the %s tag is %q, not a lowercase UUID", WorkspaceTag, ws)
	}
	return ws, nil
}

// GoPrivateTag names the module path prefixes (GOPRIVATE syntax) a compute
// workspace's module-cache fill never sends to the public proxy
// (pushgate-compute/c6h.md C6H-D19). Optional.
const GoPrivateTag = "pushgate:go-private"

// GoPrivate returns the instance's pushgate:go-private tag, "" only when
// the instance's readable tag list does not name it. Any other failure is an
// error, never "": the caller must not read an outage, or instance tags
// turned off in metadata (every tag read is then 404), as "nothing is
// private".
func (c Client) GoPrivate(ctx context.Context) (string, error) {
	hc := c.client()
	token, err := c.token(ctx, hc)
	if err != nil {
		return "", err
	}
	v, status, err := c.get(ctx, hc, token, "/latest/meta-data/tags/instance/"+GoPrivateTag)
	switch {
	case err != nil:
		return "", err
	case status == http.StatusNotFound:
		return "", c.tagAbsent(ctx, hc, token, GoPrivateTag)
	case status != http.StatusOK:
		return "", fmt.Errorf("ec2imds: the %s tag read answered HTTP %d", GoPrivateTag, status)
	}
	return v, nil
}

// maxTagList bounds the instance's tag-key list: EC2's 50 tags of at most
// 128 characters each, one per line.
const maxTagList = 8 << 10

// tagAbsent confirms key is not among the instance's tags: the tag list
// reads, and does not name it. A list that does not read (metadata tags
// off, an outage) is an error.
func (c Client) tagAbsent(ctx context.Context, hc *http.Client, token, key string) error {
	list, status, err := c.getMax(ctx, hc, token, "/latest/meta-data/tags/instance", maxTagList)
	switch {
	case err != nil:
		return err
	case status != http.StatusOK:
		return fmt.Errorf("ec2imds: the instance tag list answered HTTP %d (is InstanceMetadataTags enabled?): the %s tag cannot be shown absent", status, key)
	}
	for _, k := range strings.Split(list, "\n") {
		if strings.TrimSpace(k) == key {
			return fmt.Errorf("ec2imds: the tag list names %s, but its read answered HTTP 404", key)
		}
	}
	return nil
}

// token asks for an IMDSv2 session token. Anything but a 200 with a token is
// ErrNoIMDSv2: there is no unauthenticated path.
func (c Client) token(ctx context.Context, hc *http.Client) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.base()+"/latest/api/token", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", tokenTTL)
	resp, err := hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrNoIMDSv2, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	tok := strings.TrimSpace(string(b))
	if err != nil || resp.StatusCode != http.StatusOK || tok == "" || len(b) > maxBody {
		return "", fmt.Errorf("%w (HTTP %d)", ErrNoIMDSv2, resp.StatusCode)
	}
	return tok, nil
}

// get reads one metadata value with the session token. A body over maxBody
// is an error, never a truncated value.
func (c Client) get(ctx context.Context, hc *http.Client, token, path string) (string, int, error) {
	return c.getMax(ctx, hc, token, path, maxBody)
}

// getMax is get with a body bound of max bytes.
func (c Client) getMax(ctx context.Context, hc *http.Client, token, path string, max int) (string, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base()+path, nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("X-aws-ec2-metadata-token", token)
	resp, err := hc.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("ec2imds: %s: %w", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		// The answer is the status; the body is an error page of any size.
		return "", resp.StatusCode, nil
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, int64(max)+1))
	if err != nil {
		return "", 0, fmt.Errorf("ec2imds: %s: %w", path, err)
	}
	if len(b) > max {
		return "", 0, fmt.Errorf("ec2imds: %s answered more than %d bytes", path, max)
	}
	return string(b), resp.StatusCode, nil
}
