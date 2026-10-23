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
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
)

const (
	sdDest    = "org.freedesktop.systemd1"
	sdPath    = dbus.ObjectPath("/org/freedesktop/systemd1")
	sdManager = "org.freedesktop.systemd1.Manager"
	sdUnit    = "org.freedesktop.systemd1.Unit"
	sdService = "org.freedesktop.systemd1.Service"
)

const busTimeout = 10 * time.Second

// busCaller is the one bus operation State makes: a method call bounded by
// ctx. Tests fake it.
type busCaller interface {
	call(ctx context.Context, path dbus.ObjectPath, method string, args ...any) *dbus.Call
}

type connCaller struct{ conn *dbus.Conn }

func (c connCaller) call(ctx context.Context, path dbus.ObjectPath, method string, args ...any) *dbus.Call {
	return c.conn.Object(sdDest, path).CallWithContext(ctx, method, 0, args...)
}

// SystemBus reads a unit's state from systemd on the system bus.
type SystemBus struct {
	bus   busCaller
	close func() error
}

// ConnectSystemBus opens the system bus.
func ConnectSystemBus() (*SystemBus, error) {
	c, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, err
	}
	return &SystemBus{bus: connCaller{conn: c}, close: c.Close}, nil
}

// Close closes the bus connection.
func (b *SystemBus) Close() error { return b.close() }

// State reads ActiveState, MainPID and ControlGroup, bracketed by the unit's
// InvocationID read first and last: every start takes a new invocation, so
// equal reads mean every value belongs to one invocation. A property that is
// missing or of another type is an error, never a zero value.
func (b *SystemBus) State(ctx context.Context, unit string) (UnitState, error) {
	ctx, cancel := context.WithTimeout(ctx, busTimeout)
	defer cancel()
	var path dbus.ObjectPath
	if err := b.bus.call(ctx, sdPath, sdManager+".LoadUnit", unit).Store(&path); err != nil {
		return UnitState{}, fmt.Errorf("LoadUnit %s: %w", unit, err)
	}
	var st UnitState
	var first, last []byte
	var mainPID uint32
	for _, p := range []struct {
		name string
		into any
	}{
		{sdUnit + ".InvocationID", &first},
		{sdUnit + ".ActiveState", &st.ActiveState},
		{sdService + ".MainPID", &mainPID},
		{sdService + ".ControlGroup", &st.ControlGroup},
		{sdUnit + ".InvocationID", &last},
	} {
		// Every read is bounded by ctx, so a wedged bus cannot hold a
		// connection slot or Serve's shutdown (Codex on #15216).
		iface, name := splitProperty(p.name)
		var v dbus.Variant
		err := b.bus.call(ctx, path, "org.freedesktop.DBus.Properties.Get", iface, name).Store(&v)
		if err == nil {
			err = v.Store(p.into)
		}
		if err != nil {
			return UnitState{}, fmt.Errorf("%s: %w", p.name, err)
		}
	}
	if len(first) != 16 || !bytes.Equal(first, last) {
		return UnitState{}, errors.New("the unit's invocation changed or is absent while it was read")
	}
	st.MainPID = int(mainPID)
	return st, nil
}

// splitProperty splits "interface.Property" at its last dot.
func splitProperty(full string) (string, string) {
	i := strings.LastIndexByte(full, '.')
	return full[:i], full[i+1:]
}
