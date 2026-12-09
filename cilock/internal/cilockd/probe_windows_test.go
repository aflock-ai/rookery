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
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// TestOwnerPipeProbe is the client half of the installed-service run
// (CILOCKD_PROBE=ok or denied): it dials the real owner pipe as whoever runs
// it and prints what the service answered. It skips unless asked, so the
// ring never touches a pipe it did not start.
func TestOwnerPipeProbe(t *testing.T) {
	mode := os.Getenv("CILOCKD_PROBE")
	if mode == "" {
		t.Skip("CILOCKD_PROBE is not set")
	}
	me, _ := ProcessSID()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if mode == "squat" {
		// Hold the pipe name with a permissive pipe, as a local process
		// racing the service would, until the file named by CILOCKD_PROBE_STOP appears.
		ln, err := listenPipeSDDL(OwnerPipeName, "D:P(A;;GA;;;WD)")
		if err != nil {
			t.Fatalf("squat FAIL: %v", err)
		}
		defer func() { _ = ln.Close() }()
		// Every byte a client sends the squatter is counted; a client that
		// verifies the server first sends none. The count goes to the file
		// named by CILOCKD_PROBE_BYTES when the squat ends.
		var heard, conns atomic.Int64
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				conns.Add(1)
				go func() {
					defer func() { _ = c.Close() }()
					_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
					var b [4096]byte
					for {
						n, err := c.Read(b[:])
						heard.Add(int64(n))
						if err != nil {
							return
						}
					}
				}()
			}
		}()
		report := func() {
			if f := os.Getenv("CILOCKD_PROBE_BYTES"); f != "" {
				_ = os.WriteFile(f, []byte(fmt.Sprintf("squat-heard bytes=%d connections=%d\n", heard.Load(), conns.Load())), 0o644)
			}
		}
		defer report()
		fmt.Println("squat-held")
		for i := 0; i < 90; i++ {
			if _, err := os.Stat(os.Getenv("CILOCKD_PROBE_STOP")); err == nil {
				return
			}
			time.Sleep(time.Second)
		}
		return
	}
	dial := func() (net.Conn, error) { return DialOwnerPipe(ctx, OwnerPipeName) }
	if mode == "verified" || mode == "refused-verified" {
		dial = func() (net.Conn, error) { return DialOwnerPipeVerified(ctx) }
	}
	c, err := dial()
	if mode == "refused-verified" {
		if err == nil {
			_ = c.Close()
			t.Fatalf("probe-refused-verified FAIL as %s: the dial succeeded", me)
		}
		fmt.Printf("probe-refused-verified OK as %s: %v\n", me, err)
		return
	}
	if mode == "denied" {
		if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			if err == nil {
				_ = c.Close()
			}
			t.Fatalf("probe-denied FAIL as %s: dial returned %v, want ERROR_ACCESS_DENIED", me, err)
		}
		fmt.Printf("probe-denied OK as %s: %v\n", me, err)
		return
	}
	if err != nil {
		t.Fatalf("probe FAIL as %s: %v", me, err)
	}
	defer func() { _ = c.Close() }()
	_, _ = fmt.Fprintf(c, "GET /mcp HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", ListenAddr)
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatalf("probe FAIL as %s: no answer: %v", me, err)
	}
	fmt.Printf("probe-status as %s: %s\n", me, strings.TrimSpace(line))
	if !strings.Contains(line, " 405 ") {
		t.Fatalf("probe FAIL: GET /mcp answered %q, want 405", line)
	}
}
