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

// jade:ring local

package cilockd

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestProbeListener(t *testing.T) {
	cilockdSrv := httptest.NewServer(Guard(http.NotFoundHandler()))
	defer cilockdSrv.Close()
	squatter := httptest.NewServer(http.NotFoundHandler())
	defer squatter.Close()
	// cilockd failing the request names its protocol and must not pass (#25583).
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(ProtocolHeader, strconv.Itoa(ProtocolVersion))
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failing.Close()
	closed, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closed.Addr().String()
	_ = closed.Close()

	for _, tc := range []struct{ addr, status, state string }{
		{strings.TrimPrefix(cilockdSrv.URL, "http://"), "pass", "listening"},
		{strings.TrimPrefix(squatter.URL, "http://"), "fail", "not-cilockd"},
		{closedAddr, "fail", "not-listening"},
		{strings.TrimPrefix(failing.URL, "http://"), "fail", "service-error"},
	} {
		if got := ProbeListener(context.Background(), tc.addr); got.Status != tc.status || got.State != tc.state {
			t.Errorf("ProbeListener(%s) = %+v, want %s/%s", tc.addr, got, tc.status, tc.state)
		}
	}
}

func TestNotifyReady(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no unixgram")
	}
	t.Setenv("NOTIFY_SOCKET", "")
	if err := NotifyReady(); err != nil {
		t.Fatalf("outside systemd NotifyReady must be a no-op: %v", err)
	}
	dir, err := os.MkdirTemp("", "sdn") // short: sun_path is 104 bytes on darwin
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	sock := filepath.Join(dir, "n")
	pc, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	t.Setenv("NOTIFY_SOCKET", sock)
	if err := NotifyReady(); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, _, err := pc.ReadFromUnix(buf)
	if err != nil || string(buf[:n]) != "READY=1" {
		t.Fatalf("got %q %v, want READY=1", buf[:n], err)
	}
}
