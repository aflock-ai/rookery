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

//go:build linux

// jade:ring local

package cilockd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
)

// serveIdentifying runs a server behind the real identifying listener and
// kernel lookup, whose handler answers with the caller on its context.
func serveIdentifying(t *testing.T, id *Identity, daemonUID string) (string, *syncLog) {
	t.Helper()
	inner, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	log := &syncLog{}
	ln := &identifyingListener{Listener: inner, id: id, lookup: newTestLookup(t), log: log,
		policy: uidPolicy{daemon: daemonUID}}
	srv := &http.Server{ConnContext: ConnContext, ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, ok := mcptools.CallerFrom(r.Context())
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": ok, "caller": c})
		})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return inner.Addr().String(), log
}

// syncLog is the listener's log, read by the test while Accept writes it.
type syncLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *syncLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *syncLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// expectClosed dials addr, sends a request, and requires EOF with no byte of
// HTTP back, and the listener's log to name reason.
func expectClosed(t *testing.T, addr string, log *syncLog, reason string) {
	t.Helper()
	conn, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	b, err := io.ReadAll(conn)
	if len(b) != 0 || (err != nil && !errors.Is(err, io.EOF) && !strings.Contains(err.Error(), "reset")) {
		t.Fatalf("a %s peer read %q, %v", reason, b, err)
	}
	for i := 0; i < 50 && !strings.Contains(log.String(), reason); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(log.String(), "closed at accept: "+reason) {
		t.Fatalf("log %q, want %s", log.String(), reason)
	}
}

func getCaller(addr string) (bool, mcptools.Caller, error) {
	c := http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := c.Get("http://" + addr + "/")
	if err != nil {
		return false, mcptools.Caller{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	var v struct {
		OK     bool
		Caller mcptools.Caller
	}
	err = json.NewDecoder(resp.Body).Decode(&v)
	return v.OK, v.Caller, err
}

// TestCD7_AcceptAttachesTheKernelsCaller: an ordinary uid's connection
// carries, on every request's context, the caller the kernel names.
func TestCD7_AcceptAttachesTheKernelsCaller(t *testing.T) {
	addr, log := serveIdentifying(t, stubIdentity(t, nil), "not-a-uid")
	if os.Getuid() == 0 {
		expectClosed(t, addr, log, reasonRootUID) // ACC-4: uid 0 on every route
		return
	}
	ok, c, err := getCaller(addr)
	if err != nil || !ok || c.UID != strconv.Itoa(os.Getuid()) || c.VerifiedBy != mcptools.VerifiedBySockDiag || c.OS != "linux" {
		t.Fatalf("caller %+v ok=%v err=%v", c, ok, err)
	}
}

// TestCD7_DaemonUIDIsClosedBeforeHTTP: a peer with the daemon's uid is closed
// at accept; the client reads EOF and never a byte of HTTP.
func TestCD7_DaemonUIDIsClosedBeforeHTTP(t *testing.T) {
	addr, log := serveIdentifying(t, stubIdentity(t, nil), strconv.Itoa(os.Getuid()))
	reason := reasonDaemonUID
	if os.Getuid() == 0 {
		reason = reasonRootUID // uid 0 is refused as root before the daemon-uid row
	}
	expectClosed(t, addr, log, reason)
}

// TestCD26_FailedSelfTestAdmitsWithoutAUid: while the self-test has failed
// the uid is not read, so even the daemon's own uid is admitted, with no
// caller; the handler then serves it only the status reply (ACC-2).
func TestCD26_FailedSelfTestAdmitsWithoutAUid(t *testing.T) {
	addr, _ := serveIdentifying(t, stubIdentity(t, errors.New("down")), strconv.Itoa(os.Getuid()))
	ok, c, err := getCaller(addr)
	if err != nil || ok || c != (mcptools.Caller{}) {
		t.Fatalf("caller %+v ok=%v err=%v", c, ok, err)
	}
}

// TestCD7_UIDWithNoPasswdEntryIsServed (root): a peer whose uid has no
// passwd entry, as in a container run with --user, is identified by the
// kernel's uid alone. The lookup returns an empty username, the caller is
// complete, and the accept decision admits it.
func TestCD7_UIDWithNoPasswdEntryIsServed(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root to dial as a uid with no passwd entry")
	}
	uid := unnamedMappedUID(t)
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	dialAs(t, uid, ln.Addr().String())
	_ = ln.SetDeadline(time.Now().Add(10 * time.Second))
	conn, err := ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	c, err := newTestLookup(t).Lookup(conn)
	if err != nil || c.UID != strconv.FormatUint(uint64(uid), 10) || c.Username != "" {
		t.Fatalf("lookup %+v, %v", c, err)
	}
	if _, ok := mcptools.CallerFrom(mcptools.WithCaller(context.Background(), c)); !ok {
		t.Fatalf("a nameless caller is incomplete: %+v", c)
	}
	got, reason := admitConn(true, true, func() (mcptools.Caller, error) { return c, nil }, uidPolicy{daemon: "0"})
	if reason != "" || got == nil || routeVerdict(true, got, false, routeStatus) != nil {
		t.Fatalf("admit %+v %q", got, reason)
	}
}

// unnamedMappedUID is a uid with no passwd entry that this user namespace
// maps, so the test can setuid to it: CI's root job runs in a namespace that
// maps only the low uids, where a setuid outside the map is EINVAL.
func unnamedMappedUID(t *testing.T) uint32 {
	t.Helper()
	b, err := os.ReadFile("/proc/self/uid_map")
	if err != nil {
		t.Fatal(err)
	}
	for _, uid := range []uint32{54321, 43210, 32109, 21098} {
		if _, err := user.LookupId(strconv.FormatUint(uint64(uid), 10)); err == nil {
			continue
		}
		for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			var inside, outside, count uint64
			if n, _ := fmt.Sscan(line, &inside, &outside, &count); n == 3 && uint64(uid) >= inside && uint64(uid) < inside+count {
				return uid
			}
		}
	}
	t.Skip("no uid without a passwd entry is mapped in this user namespace")
	return 0
}

// The same caller is seen on two requests over one keep-alive connection,
// and a second connection gets its own cookie (test 8 (b), (c)).
func TestCD8_CallerIsPerConnection(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("uid 0 is closed at accept (TestCD7_AcceptAttachesTheKernelsCaller as root)")
	}
	addr, _ := serveIdentifying(t, stubIdentity(t, nil), "not-a-uid")
	cookies := map[string]bool{}
	for conn := 0; conn < 2; conn++ {
		cl := http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}}
		var first string
		for req := 0; req < 2; req++ {
			resp, err := cl.Get("http://" + addr + "/")
			if err != nil {
				t.Fatal(err)
			}
			var v struct{ Caller mcptools.Caller }
			_ = json.NewDecoder(resp.Body).Decode(&v)
			_ = resp.Body.Close()
			if req == 0 {
				first = v.Caller.Cookie
			} else if v.Caller.Cookie != first || first == "" {
				t.Fatalf("connection %d: cookie %q then %q", conn, first, v.Caller.Cookie)
			}
		}
		cl.CloseIdleConnections()
		cookies[first] = true
	}
	if len(cookies) != 2 {
		t.Fatalf("two connections shared a cookie: %v", cookies)
	}
}
