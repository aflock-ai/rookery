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
	"net/http"
	"os"
	"strings"
	"testing"
)

// TestCD26_SelfTestPassesAndAShiftedOffsetFails: the real self-test passes;
// with idiag_uid read one field late it fails, the daemon serves only the
// failed status reply, and state.json says so.
func TestCD26_SelfTestPassesAndAShiftedOffsetFails(t *testing.T) {
	// The real check, driven by an already-canceled request, still passes:
	// a dial bound to the caller's context would have failed it.
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if !NewIdentity(t.TempDir(), nil).Check(canceled) {
		t.Fatal("a canceled status request failed a healthy self-test")
	}
	if err := selfTest(context.Background(), systemSelfCheck); err != nil {
		t.Fatalf("self-test on a healthy kernel: %v", err)
	}
	diagUIDOffset = 68
	t.Cleanup(func() { diagUIDOffset = 64 })
	id := NewIdentity(t.TempDir(), nil)
	if id.Check(context.Background()) {
		t.Fatal("the self-test passed with idiag_uid read from idiag_inode")
	}
	b, err := os.ReadFile(id.statePath)
	if err != nil || !strings.Contains(string(b), CodeIdentitySelfTestFailed) {
		t.Fatalf("state.json: %s %v", b, err)
	}
	addr := serveIdentity(t, id)
	h := map[string]string{"Host": ListenAddr, "Content-Type": "application/json"}
	got := roundTrip(t, addr, http.MethodPost, "/mcp", h, statusCall)
	if !strings.Contains(string(got.body), CodeIdentitySelfTestFailed) {
		t.Fatalf("status with a shifted offset: %s", got.body)
	}
}
