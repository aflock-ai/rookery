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
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

func testPipeName(t *testing.T) string {
	t.Helper()
	return fmt.Sprintf(`\\.\pipe\cilockd-test-%d-%d`, windows.GetCurrentProcessId(), time.Now().UnixNano())
}

func mustSID(t *testing.T) string {
	t.Helper()
	sid, err := ProcessSID()
	if err != nil {
		t.Fatal(err)
	}
	return sid
}

func listenOrFatal(t *testing.T, name, sddl string) net.Listener {
	t.Helper()
	ln, err := listenPipeSDDL(name, sddl)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

func passedIdentity(t *testing.T) *Identity {
	t.Helper()
	id := &Identity{run: func(context.Context) error { return nil }, statePath: t.TempDir() + `\state.json`}
	if !id.Check(t.Context()) {
		t.Fatal("the stub self-test failed")
	}
	return id
}

// The descriptor OwnerPipeSDDL builds grants nobody else: this process holds
// neither SID, so even as the pipe's creator it cannot connect.
func TestOwnerPipeDACLRefusesAnAccountNamedNowhere(t *testing.T) {
	sddl, err := OwnerPipeSDDL(testServiceSID, testOwnerSID)
	if err != nil {
		t.Fatal(err)
	}
	name := testPipeName(t)
	listenOrFatal(t, name, sddl)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c, err := DialOwnerPipe(ctx, name)
	if err == nil {
		_ = c.Close()
		t.Fatal("an account named by neither ACE connected")
	}
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("want ERROR_ACCESS_DENIED, got %v", err)
	}
}

func TestOwnerPipeLiveDACLIsReadBackAndRefusedWhenWrong(t *testing.T) {
	me := mustSID(t)
	for name, tc := range map[string]struct {
		sddl    string
		wantErr string
	}{
		"exact":              {"D:P(A;;0x1f01ff;;;" + me + ")(A;;0x100083;;;" + testOwnerSID + ")", ""},
		"unprotected":        {"D:(A;;0x1f01ff;;;" + me + ")(A;;0x100083;;;" + testOwnerSID + ")", "protected"},
		"Everyone added":     {"D:P(A;;0x1f01ff;;;" + me + ")(A;;0x100083;;;" + testOwnerSID + ")(A;;0x100083;;;WD)", "3 ACEs"},
		"owner may create":   {"D:P(A;;0x1f01ff;;;" + me + ")(A;;0x12019f;;;" + testOwnerSID + ")", "mask"},
		"another owner":      {"D:P(A;;0x1f01ff;;;" + me + ")(A;;0x100083;;;" + testOtherSID + ")", "no ACE for " + testOwnerSID},
		"authenticated user": {"D:P(A;;0x1f01ff;;;" + me + ")(A;;0x100083;;;AU)", "no ACE for " + testOwnerSID},
	} {
		t.Run(name, func(t *testing.T) {
			pipe := testPipeName(t)
			ln := listenOrFatal(t, pipe, tc.sddl)
			go func() { _, _ = ln.Accept() }() // an instance is connectable only while an Accept is pending
			err := verifyLivePipe(pipe, me, testOwnerSID)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("the right DACL was refused: %v", err)
			case tc.wantErr != "" && err == nil:
				t.Fatal("a wrong DACL was accepted")
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Fatalf("error %q does not mention %q", err, tc.wantErr)
			}
		})
	}
}

func TestOwnerPipeFirstInstanceRefusesAnExistingName(t *testing.T) {
	me := mustSID(t)
	name := testPipeName(t)
	sddl := "D:P(A;;GA;;;" + me + ")"
	listenOrFatal(t, name, sddl)
	if ln, err := listenPipeSDDL(name, sddl); err == nil {
		_ = ln.Close()
		t.Fatal("a second first-instance create on the same name succeeded")
	}
}

func TestListenOwnerPipeRefusesAnyAccountButTheService(t *testing.T) {
	ln, err := ListenOwnerPipe(testOwnerSID, nil, io.Discard)
	if err == nil {
		_ = ln.Close()
		t.Fatal("ListenOwnerPipe served as a non-service account")
	}
}

// The per-connection SID check, apart from the DACL: this process is allowed
// by the DACL, and the listener's owner is another SID, so it is closed.
func TestOwnerPipeListenerClosesAnotherUsersSID(t *testing.T) {
	me := mustSID(t)
	name := testPipeName(t)
	ln := OwnerPipeListener(listenOrFatal(t, name, "D:P(A;;GA;;;"+me+")"), passedIdentity(t), testOtherSID, io.Discard)
	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			accepted <- c
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c, err := DialOwnerPipe(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := c.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("the server answered a connection from another SID")
	}
	select {
	case <-accepted:
		t.Fatal("a connection from another SID reached the HTTP server")
	default:
	}
}

func TestOwnerPipeListenerAdmitsTheOwnerWithItsSID(t *testing.T) {
	me := mustSID(t)
	name := testPipeName(t)
	ln := OwnerPipeListener(listenOrFatal(t, name, "D:P(A;;GA;;;"+me+")"), passedIdentity(t), me, io.Discard)
	type result struct {
		c   net.Conn
		err error
	}
	got := make(chan result, 1)
	go func() { c, err := ln.Accept(); got <- result{c, err} }()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cl, err := DialOwnerPipe(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cl.Close() }()
	if _, err := cl.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-got:
		if r.err != nil {
			t.Fatal(r.err)
		}
		defer func() { _ = r.c.Close() }()
		ic, ok := r.c.(*identifiedConn)
		if !ok || ic.caller == nil || ic.caller.SID != me {
			t.Fatalf("admitted conn %T carries %+v, want SID %s", r.c, ic, me)
		}
		b := make([]byte, 5)
		if _, err := io.ReadFull(r.c, b); err != nil || string(b) != "hello" {
			t.Fatalf("replayed bytes %q err %v, want hello", b, err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the owner was not admitted")
	}
}

func TestOwnerPipeIdentitySelfTest(t *testing.T) {
	id := NewOwnerPipeIdentity(t.TempDir(), io.Discard)
	if !id.Check(t.Context()) {
		t.Fatal("the pipe identity self-test failed on a host that can run it")
	}
}

// Nothing listens on 7717 unless cilockd was started with TCP on; the test
// host runs no cilockd.
func TestNothingListensOnTheLoopbackPortByDefault(t *testing.T) {
	c, err := net.DialTimeout("tcp4", ListenAddr, time.Second)
	if err == nil {
		_ = c.Close()
		t.Fatalf("something listens on %s", ListenAddr)
	}
}

var _ = winio.PipeImpLevelIdentification
