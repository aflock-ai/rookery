// jade:ring local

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

package ec2imds

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

const (
	tenant   = "5b3f6f0a-0000-4000-8000-000000000001"
	instance = "i-053c359ab31c43198"
	token    = "AQAEAtok"
)

// imds is a metadata service. With v1 set it is IMDSv1 only: PUT for a
// token is refused and every GET answers without one. It records every
// request that arrived without the session token.
type imds struct {
	v1        bool
	tags      map[string]string // nil: tags are off (404 for every tag)
	instance  string
	mu        sync.Mutex
	untokened []string
}

func (m *imds) serve(t *testing.T) Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && r.URL.Path == "/latest/api/token" {
			if m.v1 || r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds") == "" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_, _ = w.Write([]byte(token))
			return
		}
		if r.Header.Get("X-aws-ec2-metadata-token") != token {
			m.mu.Lock()
			m.untokened = append(m.untokened, r.URL.Path)
			m.mu.Unlock()
			if !m.v1 {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
		}
		switch {
		case r.URL.Path == "/latest/meta-data/tags/instance" && m.tags != nil:
			keys := make([]string, 0, len(m.tags))
			for k := range m.tags {
				keys = append(keys, k)
			}
			_, _ = w.Write([]byte(strings.Join(keys, "\n")))
		case r.URL.Path == "/latest/meta-data/instance-id":
			_, _ = w.Write([]byte(m.instance))
		case strings.HasPrefix(r.URL.Path, "/latest/meta-data/tags/instance/"):
			v, ok := m.tags[strings.TrimPrefix(r.URL.Path, "/latest/meta-data/tags/instance/")]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(strings.Repeat("<html>not found</html>", 100)))
				return
			}
			_, _ = w.Write([]byte(v))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return Client{Base: srv.URL, HTTP: srv.Client()}
}

func TestReadReturnsTheTagsTenantAndTheInstance(t *testing.T) {
	m := &imds{tags: map[string]string{TenantTag: tenant}, instance: instance}
	id, err := m.serve(t).Read(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if id != (Identity{TenantID: tenant, InstanceID: instance}) {
		t.Fatalf("read %+v", id)
	}
	if len(m.untokened) != 0 {
		t.Fatalf("reads without the session token: %v", m.untokened)
	}
}

// An IMDSv1-only service is refused before any metadata is read: there is
// no unauthenticated fallback, even though v1 would have answered.
func TestReadRefusesIMDSv1(t *testing.T) {
	m := &imds{v1: true, tags: map[string]string{TenantTag: tenant}, instance: instance}
	_, err := m.serve(t).Read(context.Background())
	if !errors.Is(err, ErrNoIMDSv2) {
		t.Fatalf("got %v, want ErrNoIMDSv2", err)
	}
	if len(m.untokened) != 0 {
		t.Fatalf("fell back to unauthenticated reads: %v", m.untokened)
	}
}

func TestReadRefusesAMissingTag(t *testing.T) {
	for name, tags := range map[string]map[string]string{
		"tags off":       nil,
		"no tenant tag":  {"Name": "workspace"},
		"other tag only": {"pushgate:expires": "2027-01-01T00:00:00Z"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := (&imds{tags: tags, instance: instance}).serve(t).Read(context.Background())
			if !errors.Is(err, ErrNoTenantTag) {
				t.Fatalf("got %v, want ErrNoTenantTag", err)
			}
		})
	}
}

// The tag is a claim the platform checks, but it must at least be one tenant
// id spelled one way: no trailing newline, no upper case, no path, no nil.
func TestReadRefusesATagThatIsNotOneTenantID(t *testing.T) {
	for _, bad := range []string{
		"", tenant + "\n", strings.ToUpper(tenant), "../" + tenant, tenant + "," + tenant,
		"00000000-0000-0000-0000-000000000000", "5b3f6f0a00004000800000000000001", strings.Repeat("a", 300),
	} {
		_, err := (&imds{tags: map[string]string{TenantTag: bad}, instance: instance}).serve(t).Read(context.Background())
		if err == nil {
			t.Errorf("tag %q accepted", bad)
		}
	}
}

func TestReadRefusesAnInstanceIDThatIsNotOne(t *testing.T) {
	for _, bad := range []string{"", "i-123", "i-053C359AB31C43198", "i-053c359ab31c43198\n", "arn:aws:ec2:x"} {
		_, err := (&imds{tags: map[string]string{TenantTag: tenant}, instance: bad}).serve(t).Read(context.Background())
		if err == nil {
			t.Errorf("instance id %q accepted", bad)
		}
	}
}

// The default client never sends the metadata token through a proxy and
// never follows a redirect off the metadata address.
func TestDefaultClientHasNoProxyAndNoRedirects(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://proxy.example:3128")
	hc := Client{}.client()
	tr, ok := hc.Transport.(*http.Transport)
	if !ok {
		t.Fatal("the default client has no http.Transport")
	}
	if tr.Proxy != nil {
		u, err := tr.Proxy(httptest.NewRequest(http.MethodPut, Endpoint+"/latest/api/token", nil))
		if err != nil || u != nil {
			t.Fatalf("the metadata request would go through a proxy: %v %v", u, err)
		}
	}
	// A redirect off the metadata address is refused before it is followed:
	// the second server never sees a request.
	var reached int
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached++ }))
	defer elsewhere.Close()
	away := httptest.NewServer(http.RedirectHandler(elsewhere.URL, http.StatusTemporaryRedirect))
	defer away.Close()
	if _, err := (Client{Base: away.URL}).Read(context.Background()); err == nil || reached != 0 {
		t.Fatalf("redirect followed: err=%v, %d requests reached the other server", err, reached)
	}
	srv := httptest.NewServer(http.RedirectHandler("http://example.invalid/", http.StatusFound))
	defer srv.Close()
	_, err := Client{Base: srv.URL}.Read(context.Background())
	if !errors.Is(err, ErrNoIMDSv2) {
		t.Fatalf("got %v, want the redirect refused", err)
	}
}

func TestWorkspaceReadsOneCanonicalUUID(t *testing.T) {
	ws := "7c1e2a90-0000-4000-8000-0000000000aa"
	got, err := (&imds{tags: map[string]string{WorkspaceTag: ws}, instance: instance}).serve(t).Workspace(context.Background())
	if err != nil || got != ws {
		t.Fatalf("got %q, %v", got, err)
	}
	for _, bad := range []string{"", ws + "\n", strings.ToUpper(ws), "00000000-0000-0000-0000-000000000000", "../" + ws} {
		if _, err := (&imds{tags: map[string]string{WorkspaceTag: bad}, instance: instance}).serve(t).Workspace(context.Background()); err == nil {
			t.Errorf("tag %q accepted", bad)
		}
	}
	if _, err := (&imds{tags: map[string]string{TenantTag: tenant}, instance: instance}).serve(t).Workspace(context.Background()); err == nil {
		t.Error("a missing workspace tag was accepted")
	}
	if _, err := (&imds{v1: true, tags: map[string]string{WorkspaceTag: ws}}).serve(t).Workspace(context.Background()); !errors.Is(err, ErrNoIMDSv2) {
		t.Errorf("IMDSv1: got %v, want ErrNoIMDSv2", err)
	}
}

// The private-prefix tag is optional: absent is "", and every other failure
// is an error, never "" (C6H-D19).
func TestGoPrivateReadsTheTagAndRefusesAnOutage(t *testing.T) {
	got, err := (&imds{tags: map[string]string{GoPrivateTag: "corp.example,github.com/Corp"}}).serve(t).GoPrivate(context.Background())
	if err != nil || got != "corp.example,github.com/Corp" {
		t.Fatalf("got %q, %v", got, err)
	}
	if got, err := (&imds{tags: map[string]string{TenantTag: tenant, "Name": "ws"}}).serve(t).GoPrivate(context.Background()); err != nil || got != "" {
		t.Errorf("no tag: got %q, %v", got, err)
	}
	// Tags off in metadata: every tag read is 404, the configured tag
	// included, so 404 alone never means "nothing is private".
	if got, err := (&imds{}).serve(t).GoPrivate(context.Background()); err == nil {
		t.Errorf("tags off: got %q with no error", got)
	}
	// A list that names the tag its read could not find is not absence.
	listed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut:
			_, _ = w.Write([]byte(token))
		case r.URL.Path == "/latest/meta-data/tags/instance":
			_, _ = w.Write([]byte(TenantTag + "\n" + GoPrivateTag))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer listed.Close()
	if got, err := (Client{Base: listed.URL, HTTP: listed.Client()}).GoPrivate(context.Background()); err == nil {
		t.Errorf("a listed tag that read 404 answered %q with no error", got)
	}
	if _, err := (&imds{v1: true, tags: map[string]string{GoPrivateTag: "corp.example"}}).serve(t).GoPrivate(context.Background()); !errors.Is(err, ErrNoIMDSv2) {
		t.Errorf("IMDSv1: got %v, want ErrNoIMDSv2", err)
	}
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			_, _ = w.Write([]byte(token))
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer down.Close()
	if got, err := (Client{Base: down.URL, HTTP: down.Client()}).GoPrivate(context.Background()); err == nil {
		t.Errorf("a failed read answered %q with no error", got)
	}
	long := (&imds{tags: map[string]string{GoPrivateTag: strings.Repeat("a", 300)}}).serve(t)
	if got, err := long.GoPrivate(context.Background()); err == nil {
		t.Errorf("an oversized tag answered %q with no error", got)
	}
}
