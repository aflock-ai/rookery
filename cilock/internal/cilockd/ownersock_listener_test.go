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

//go:build linux || darwin

// jade:ring local

package cilockd

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
)

// The listener end to end, as the owner: a request over the socket reaches
// the handler with the kernel's caller on its context; the same listener
// closes a peer when told the owner is another uid, before any HTTP is read.
func TestOwnerListenerServesTheOwnerAndClosesOthers(t *testing.T) {
	uid := os.Getuid()
	serve := func(t *testing.T, owner int) (OwnerSocket, *bytes.Buffer) {
		s := sockAt(shortBase(t))
		raw, err := ListenOwner(context.Background(), s, uid)
		if err != nil {
			t.Fatal(err)
		}
		id := NewOwnerIdentity(s, uid, io.Discard)
		if !id.Check(context.Background()) {
			t.Fatal("the owner self-test failed on a socket cilockd just made")
		}
		log := &bytes.Buffer{}
		srv := &http.Server{
			ConnContext: ConnContext,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				c, _ := mcptools.CallerFrom(r.Context())
				_, _ = w.Write([]byte(c.Key() + " " + c.VerifiedBy))
			}),
		}
		go func() { _ = srv.Serve(OwnerListener(raw, id, owner, log)) }()
		t.Cleanup(func() { _ = srv.Close() })
		return s, log
	}
	client := func(s OwnerSocket) *http.Client {
		return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", s.Path)
			}}}
	}
	t.Run("owner", func(t *testing.T) {
		s, _ := serve(t, uid)
		resp, err := client(s).Get("http://cilockd/")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var b bytes.Buffer
		_, _ = b.ReadFrom(resp.Body)
		got := b.String()
		if !strings.HasPrefix(got, "uid:") || !(strings.HasSuffix(got, mcptools.VerifiedBySoPeer) || strings.HasSuffix(got, mcptools.VerifiedByLocalPeer)) {
			t.Fatalf("handler saw %q", got)
		}
	})
	t.Run("another uid", func(t *testing.T) {
		s, log := serve(t, uid+1) // the daemon believes it is another user
		if resp, err := client(s).Get("http://cilockd/"); err == nil {
			_ = resp.Body.Close()
			t.Fatal("a peer that is not the owner was served")
		}
		if !strings.Contains(log.String(), reasonNotOwner) {
			t.Fatalf("the refusal was not logged: %q", log.String())
		}
	})
}

// The longest socket path ResolveOwnerSocket accepts still binds and still
// passes the self-test, whose probe socket sits beside it.
func TestLongestAcceptedPathBindsAndSelfTests(t *testing.T) {
	d := shortBase(t)
	const want = ownerSocketMaxPath - len("/cilockd/mcp.sock")
	n := want - len(d) - 1
	if n < 1 {
		t.Skipf("the temp directory %s is already too long", d)
	}
	base := filepath.Join(d, strings.Repeat("a", n))
	if err := os.Mkdir(base, 0o700); err != nil {
		t.Fatal(err)
	}
	s := sockAt(base)
	if len(s.Path) != ownerSocketMaxPath {
		t.Fatalf("path is %d bytes, want %d", len(s.Path), ownerSocketMaxPath)
	}
	ln, err := ListenOwner(context.Background(), s, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	if !NewOwnerIdentity(s, os.Getuid(), io.Discard).Check(context.Background()) {
		t.Fatal("the self-test failed at the longest accepted path")
	}
}
