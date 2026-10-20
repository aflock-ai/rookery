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

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
)

// closedLoopbackAddr returns a loopback address nothing listens on.
func closedLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func daemonRows(checks []DoctorCheck) map[string]DoctorCheck {
	out := map[string]DoctorCheck{}
	for _, c := range checks {
		if strings.HasPrefix(c.Name, "daemon-") {
			out[c.Name] = c
		}
	}
	return out
}

// Every daemon-* name is reported, never dropped, and none of them can fail
// a machine that has no daemon (cilockd-ux.md, the cilock doctor row).
func TestDaemonChecksNoDaemonAreAllSkip(t *testing.T) {
	rows := daemonRows(daemonChecks(context.Background(), closedLoopbackAddr(t)))
	if len(rows) != len(daemonCheckNames) {
		t.Fatalf("got %d daemon rows, want %d: %v", len(rows), len(daemonCheckNames), rows)
	}
	for _, name := range daemonCheckNames {
		c, ok := rows[name]
		if !ok {
			t.Errorf("%s dropped", name)
			continue
		}
		if c.Status != doctorSkip || strings.TrimSpace(c.Detail) == "" {
			t.Errorf("%s: %s %q, want skip with a reason", name, c.Status, c.Detail)
		}
	}
	if !strings.Contains(rows[checkNameDaemonReachable].Detail, "nothing answers") {
		t.Errorf("daemon-reachable must say what it measured: %q", rows[checkNameDaemonReachable].Detail)
	}
}

// daemon-reachable is the one row this cilock can measure, so it reports the
// real state of the port: cilockd answering, or something else holding it.
func TestDaemonReachableReportsWhatHoldsThePort(t *testing.T) {
	cilockdLike := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(cilockd.ProtocolHeader, "1")
		w.WriteHeader(http.StatusNotFound)
	}))
	defer cilockdLike.Close()
	squatter := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer squatter.Close()

	for _, tc := range []struct {
		name, addr, status, says string
	}{
		{"cilockd answers", strings.TrimPrefix(cilockdLike.URL, "http://"), doctorPass, "answers"},
		{"something else", strings.TrimPrefix(squatter.URL, "http://"), doctorWarn, "not cilockd"},
	} {
		rows := daemonRows(daemonChecks(context.Background(), tc.addr))
		c := rows[checkNameDaemonReachable]
		if c.Status != tc.status || !strings.Contains(c.Detail, tc.says) {
			t.Errorf("%s: %s %q, want %s containing %q", tc.name, c.Status, c.Detail, tc.status, tc.says)
		}
		for name, row := range rows {
			if row.Status == doctorFail {
				t.Errorf("%s: %s fails; no daemon row fails before the daemon signs anything", tc.name, name)
			}
		}
	}
}

// A probe that could not be read (here: the context is already cancelled) is
// never reported as "nothing answers": unread is not absent.
func TestDaemonReachableUnreadIsNotAbsent(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := daemonRows(daemonChecks(ctx, closedLoopbackAddr(t)))[checkNameDaemonReachable]
	if c.Status == doctorSkip || strings.Contains(c.Detail, "nothing answers") {
		t.Fatalf("an unread probe reported as absent: %s %q", c.Status, c.Detail)
	}
	if c.Status == doctorFail {
		t.Fatalf("an unread probe must not fail today's path: %q", c.Detail)
	}
	// The rows that depend on the port must not claim it is free either.
	for name, row := range daemonRows(daemonChecks(ctx, closedLoopbackAddr(t))) {
		if strings.Contains(row.Detail, "no daemon answers") {
			t.Errorf("%s claims no daemon answers after an unread probe: %q", name, row.Detail)
		}
	}
}

// Proof 3 of D0: `cilock doctor --json` on a clean machine is ok, with every
// daemon row present and skip.
func TestDoctorJSONCleanMachineIsOKWithDaemonRowsSkipped(t *testing.T) {
	isolateStores(t)
	t.Setenv("CILOCK_SKIP_VERSION_CHECK", "1")
	daemonProbeAddr = closedLoopbackAddr(t)
	t.Cleanup(func() { daemonProbeAddr = cilockd.ListenAddr })

	var platform *httptest.Server
	platform = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/judge-configuration" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"archivista_url": platform.URL + "/archivista"})
	}))
	defer platform.Close()

	cmd := DoctorCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--json", "--platform-url", platform.URL})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("doctor on a clean machine: %v\n%s", err, out.String())
	}
	var report DoctorReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("doctor --json is not one JSON object: %v\n%s", err, out.String())
	}
	if !report.OK {
		t.Fatalf("clean machine: ok is false\n%s", out.String())
	}
	rows := daemonRows(report.Checks)
	for _, name := range daemonCheckNames {
		if c, ok := rows[name]; !ok || c.Status != doctorSkip {
			t.Errorf("%s: %+v, want present and skip", name, c)
		}
	}
}

// Every daemon-reachable hint is a command the person can run, not prose
// (AG-7, cilock-d-ux.md F7): a port held by something else, or a probe that
// could not be read, names the OS's own command that shows what holds it.
func TestDaemonReachableHintsAreRunnableCommands(t *testing.T) {
	squatter := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer squatter.Close()
	addr := strings.TrimPrefix(squatter.URL, "http://")
	c := daemonRows(daemonChecks(context.Background(), addr))[checkNameDaemonReachable]
	if want := "`" + portHolderCommand(runtime.GOOS, addr) + "`"; !strings.Contains(c.Hint, want) {
		t.Errorf("squatter hint %q does not name %s", c.Hint, want)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	closed := closedLoopbackAddr(t)
	c = daemonRows(daemonChecks(ctx, closed))[checkNameDaemonReachable]
	if !strings.Contains(c.Hint, "`cilock doctor`") || !strings.Contains(c.Hint, "`"+portHolderCommand(runtime.GOOS, closed)+"`") {
		t.Errorf("unread hint %q does not name `cilock doctor` and the port-holder command", c.Hint)
	}
	for goos, want := range map[string]string{
		"darwin":  "lsof -nP -iTCP:7717 -sTCP:LISTEN",
		"linux":   "ss -ltnp 'sport = :7717'",
		"windows": "netstat -ano -p tcp | findstr :7717",
	} {
		if got := portHolderCommand(goos, "127.0.0.1:7717"); got != want {
			t.Errorf("%s: %q, want %q", goos, got, want)
		}
	}
}
