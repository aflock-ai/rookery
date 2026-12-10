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
	"context"
	"net/http"
	"os"
	"strings"
	"testing"
)

func TestProbeOwnerSocket(t *testing.T) {
	uid := os.Getuid()
	t.Run("no socket: fall back to loopback", func(t *testing.T) {
		if _, ok := ProbeOwnerSocket(context.Background(), sockAt(shortBase(t)), uid); ok {
			t.Fatal("reported a socket where none exists")
		}
	})
	t.Run("a cilockd answers", func(t *testing.T) {
		s := routedOwnerDaemon(t, newFakeHosted(t))
		st, ok := ProbeOwnerSocket(context.Background(), s, uid)
		if !ok || st.Status != statusPass || st.State != "listening" || st.URL != "unix:"+s.Path {
			t.Fatalf("%+v ok=%v", st, ok)
		}
	})
	t.Run("a stale socket nobody accepts on falls back to loopback", func(t *testing.T) {
		s := sockAt(shortBase(t))
		ln, err := ListenOwner(context.Background(), s, uid)
		if err != nil {
			t.Fatal(err)
		}
		ln.SetUnlinkOnClose(false)
		_ = ln.Close()
		if st, ok := ProbeOwnerSocket(context.Background(), s, uid); ok {
			t.Fatalf("a refused connect was reported as an answer: %+v", st)
		}
	})
	t.Run("cilockd failing the request is a service error, not a pass", func(t *testing.T) {
		s := sockAt(shortBase(t))
		ln, err := ListenOwner(context.Background(), s, uid)
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: Guard(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })
		st, ok := ProbeOwnerSocket(context.Background(), s, uid)
		if !ok || st.Status != statusFail || st.State != stateServiceError || !strings.Contains(st.Detail, "500") {
			t.Fatalf("%+v ok=%v", st, ok)
		}
	})
	t.Run("a socket that is not the owner's is refused, not answered", func(t *testing.T) {
		s := routedOwnerDaemon(t, newFakeHosted(t))
		if err := os.Chmod(s.Path, 0o666); err != nil {
			t.Fatal(err)
		}
		st, ok := ProbeOwnerSocket(context.Background(), s, uid)
		if !ok || st.Status != statusFail || st.State != "refused" {
			t.Fatalf("%+v ok=%v", st, ok)
		}
	})
}
