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

package cli

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
)

// cilockdOnLoopback is a TCP server that answers as cilockd does.
func cilockdOnLoopback(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(cilockd.ProtocolHeader, "1")
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

// A cilockd that answers only on loopback TCP is running, so `daemon status`
// passes, but `cilock mcp` dials only the owner-only socket and will not reach
// it (#25388 item 4). The report must say so and name the socket it would use,
// or an agent reads "listening" and registers a server that cannot connect.
func TestDaemonStatusSaysALoopbackOnlyDaemonIsNotReachedByCilockMCP(t *testing.T) {
	base := ownerRuntimeDir(t)
	sock := filepath.Join(base, "cilockd", "mcp.sock")
	st := ownerThenLoopback(context.Background(), cilockdOnLoopback(t))
	if st.Status != doctorPass || st.State != "listening" {
		t.Fatalf("a cilockd on loopback is running: %+v", st)
	}
	for _, want := range []string{"loopback TCP only", "cilock mcp", sock, "cilock -d"} {
		if !strings.Contains(st.Detail, want) {
			t.Errorf("detail %q does not name %q", st.Detail, want)
		}
	}
}

// With a cilockd on the owner socket the answer is the socket's, with no
// loopback note, even while something also answers the port.
func TestDaemonStatusOnTheOwnerSocketCarriesNoLoopbackNote(t *testing.T) {
	s := startOwner(t)
	st := ownerThenLoopback(context.Background(), cilockdOnLoopback(t))
	if st.Status != doctorPass || st.URL != "unix:"+s.sock || strings.Contains(st.Detail, "loopback TCP only") {
		t.Fatalf("owner socket answer: %+v", st)
	}
}

// Nothing on either: a failure, and no note about a daemon that is not there.
func TestDaemonStatusWithNoDaemonCarriesNoLoopbackNote(t *testing.T) {
	ownerRuntimeDir(t)
	st := ownerThenLoopback(context.Background(), closedLoopbackAddr(t))
	if st.Status == doctorPass || strings.Contains(st.Detail, "loopback TCP only") {
		t.Fatalf("no daemon: %+v", st)
	}
}

// doctor's daemon-reachable row says the same, with a hint to run.
func TestDoctorSaysALoopbackOnlyDaemonIsNotReachedByCilockMCP(t *testing.T) {
	base := ownerRuntimeDir(t)
	sock := filepath.Join(base, "cilockd", "mcp.sock")
	c, port := ownerThenPort(context.Background(), cilockdOnLoopback(t))
	if c.Status != doctorPass || port != portAnswered {
		t.Fatalf("a cilockd on loopback is reachable: %+v", c)
	}
	if !strings.Contains(c.Detail, "loopback TCP only") || !strings.Contains(c.Detail, sock) {
		t.Errorf("detail %q does not say loopback only and name %s", c.Detail, sock)
	}
	if !strings.Contains(c.Hint, "cilock -d") {
		t.Errorf("hint %q does not name the start command", c.Hint)
	}
}

// A stopped service with nothing on the loopback port is reported stopped,
// with its start hint, as `daemon status` reports it (stoppedOrLoopback); a
// cilockd that answers the port is still reported as what answered (#25520).
func TestDoctorKeepsAStoppedServiceWhenThePortIsQuiet(t *testing.T) {
	stopped := cilockd.ListenerState{Status: doctorFail, State: cilockd.StateNotListening, URL: "pipe:x", Detail: "the cilockd service is installed and stopped", Kind: cilockd.DownStopped}
	ch := cilockd.OwnerChannel{Where: "x", Noun: cilockd.NounPipe,
		Check:   func() error { return errors.New("the cilockd service is installed and stopped") },
		Probe:   func(context.Context) (cilockd.ListenerState, bool) { return stopped, true },
		FixHint: "another account", FixHintFor: func(k string) string {
			if k == cilockd.DownStopped {
				return "an administrator starts it: `net start cilockd`"
			}
			return ""
		}}
	c, port := channelThenPort(t.Context(), ch, closedLoopbackAddr(t))
	if port != portRefused || c.Status != doctorWarn || !strings.Contains(c.Detail, "installed and stopped") ||
		strings.Contains(c.Detail, "could not be read") || !strings.Contains(c.Hint, "net start cilockd") {
		t.Errorf("a stopped service and a quiet port: %+v (port %v)", c, port)
	}
	c, port = channelThenPort(t.Context(), ch, cilockdOnLoopback(t))
	if port != portAnswered || c.Status != doctorPass || strings.Contains(c.Detail, "stopped") {
		t.Errorf("a stopped service and a cilockd on the port: %+v (port %v)", c, port)
	}
}
