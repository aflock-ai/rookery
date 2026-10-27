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
	"net/netip"
	"testing"
)

// These run natively on the cilockd-matrix Windows legs (x64 and arm64),
// whose account is an administrator, so the resolver can enable
// SeDebugPrivilege. They are windows.md §4.7's experiments U-W3, U-W4 and
// U-W6 as tests; U-W1, U-W1b, U-W2 and U-W5 need services, scheduled tasks
// and a second account and are run by the W11 harness.

func newTestResolver(t *testing.T) *Resolver {
	t.Helper()
	r, err := NewResolver()
	if err != nil {
		t.Fatalf("NewResolver (the Windows legs run as an administrator): %v", err)
	}
	return r
}

// §4.6: the resolver names this process for its own loopback pair, and
// refuses a tuple that does not exist (the negative control).
func TestWindowsResolverSelfTest(t *testing.T) {
	r := newTestResolver(t)
	if err := r.SelfTest(context.Background()); err != nil {
		t.Fatal(err)
	}
	ln := loopbackListener(t)
	l := ln.Addr().(*net.TCPAddr).AddrPort()
	for _, ghost := range []netip.AddrPort{
		netip.AddrPortFrom(l.Addr(), l.Port()),
		netip.MustParseAddrPort("127.0.0.1:1"),
	} {
		if c, err := r.LookupTuple(l, ghost, r.selfPID); err == nil {
			t.Errorf("named %+v for nonexistent %s->%s", c, ghost, l)
		}
	}
}
