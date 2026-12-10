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
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// The client sends nothing to a pipe served by a process other than the one
// the service control manager reports for cilockd, even when the query
// itself succeeds. This test process serves the pipe.
func TestDialVerifiedChecksTheServerPid(t *testing.T) {
	me := mustSID(t)
	name := testPipeName(t)
	ln := listenOrFatal(t, name, "D:P(A;;GA;;;"+me+")")
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	pid := windows.GetCurrentProcessId()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	c, err := dialVerified(ctx, name, func() (uint32, error) { return pid, nil })
	if err != nil {
		t.Fatalf("the service is the pipe's server and was refused: %v", err)
	}
	_ = c.Close()

	if c, err := dialVerified(ctx, name, func() (uint32, error) { return pid + 1, nil }); err == nil {
		_ = c.Close()
		t.Fatal("a pipe served by another process than the service was accepted")
	} else if !strings.Contains(err.Error(), "not the cilockd service") {
		t.Fatalf("refused for the wrong reason: %v", err)
	}

	calls := 0
	if c, err := dialVerified(ctx, name, func() (uint32, error) {
		calls++
		if calls == 1 {
			return pid, nil
		}
		return pid + 7, nil
	}); err == nil {
		_ = c.Close()
		t.Fatal("a service that changed process during the dial was accepted")
	} else if !errors.Is(err, ErrServiceRestarted) || errors.Is(err, ErrNotTheService) {
		// The pipe's server was the service before the restart: a retry,
		// not another process on the pipe (#25520).
		t.Fatalf("refused for the wrong reason: %v", err)
	}

	calls = 0
	if c, err := dialVerified(ctx, name, func() (uint32, error) {
		calls++
		if calls == 1 {
			return pid, nil
		}
		return 0, fmt.Errorf("%w: could not read the cilockd service's state: %w", errSCMUnreadable, windows.RPC_S_SERVER_UNAVAILABLE)
	}); err == nil {
		_ = c.Close()
		t.Fatal("a dial whose second SCM read failed was accepted")
	} else if !isServiceState(err) || serviceDownKind(err) != DownSCMUnreadable {
		// The failed second read stays an unreadable SCM, never a timeout (#25520).
		t.Fatalf("the second read's failure lost its tag: %v", err)
	}

	if c, err := dialVerified(ctx, name, func() (uint32, error) { return 0, errors.New("access is denied") }); err == nil {
		_ = c.Close()
		t.Fatal("an unqueryable service was accepted")
	} else if !strings.Contains(err.Error(), "access is denied") || strings.Contains(err.Error(), "not the cilockd service") {
		// dialVerified hands the service query's own error up unchanged
		// (pipeNotRunning and serviceDownKind classify it), so a denied query
		// is not reported as a stopped or absent service.
		t.Fatalf("refused for the wrong reason: %v", err)
	}
}

func TestServiceProcessIDOfAMissingServiceIsAnError(t *testing.T) {
	if pid, err := serviceProcessID("cilockd-no-such-service"); err == nil {
		t.Fatalf("a service that does not exist has pid %d", pid)
	}
}
