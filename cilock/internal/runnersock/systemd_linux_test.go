// jade:ring local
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

package runnersock

import (
	"context"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/require"
)

// stallingBus answers LoadUnit and then never answers a property read until
// ctx ends, as a wedged systemd would.
type stallingBus struct{ calls []string }

func (b *stallingBus) call(ctx context.Context, _ dbus.ObjectPath, method string, _ ...any) *dbus.Call {
	b.calls = append(b.calls, method)
	if method == sdManager+".LoadUnit" {
		return &dbus.Call{Body: []any{dbus.ObjectPath("/org/freedesktop/systemd1/unit/x")}}
	}
	<-ctx.Done()
	return &dbus.Call{Err: ctx.Err()}
}

// Codex on #15216: every property read is bounded by the caller's context,
// so a wedged bus cannot hold a connection slot or the server's shutdown.
func TestStateStopsWhenItsContextEnds(t *testing.T) {
	b := &stallingBus{}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := (&SystemBus{bus: b}).State(ctx, "gitlab-runner.service")
	require.Error(t, err)
	require.Less(t, time.Since(start), 5*time.Second)
	require.Equal(t, []string{sdManager + ".LoadUnit", "org.freedesktop.DBus.Properties.Get"}, b.calls)
}

func TestSplitProperty(t *testing.T) {
	iface, name := splitProperty(sdService + ".MainPID")
	require.Equal(t, sdService, iface)
	require.Equal(t, "MainPID", name)
}
