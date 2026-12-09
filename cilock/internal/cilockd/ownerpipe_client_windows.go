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

//go:build windows

package cilockd

import (
	"context"
	"fmt"
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

// serviceProcessID is the process id the service control manager reports for
// the running service name. It needs only the right to query status, which
// every signed-in user has.
func serviceProcessID(name string) (uint32, error) {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, err
	}
	defer func() { _ = windows.CloseServiceHandle(m) }()
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	s, err := windows.OpenService(m, n, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return 0, fmt.Errorf("the %s service is not installed or cannot be queried: %w", name, err)
	}
	defer func() { _ = windows.CloseServiceHandle(s) }()
	var st windows.SERVICE_STATUS_PROCESS
	var need uint32
	if err := windows.QueryServiceStatusEx(s, windows.SC_STATUS_PROCESS_INFO, (*byte)(unsafe.Pointer(&st)), uint32(unsafe.Sizeof(st)), &need); err != nil {
		return 0, err
	}
	if st.CurrentState != windows.SERVICE_RUNNING || st.ProcessId == 0 {
		return 0, fmt.Errorf("the %s service is not running (state %d)", name, st.CurrentState)
	}
	return st.ProcessId, nil
}

// DialOwnerPipeVerified connects to the owner pipe and returns the connection
// only when the process serving it is the running cilockd service, read from
// the service control manager before and after the pipe's own report. Nothing
// is written before this returns, so a process that created the pipe name
// first receives no token. An attacker's pipe is refused, never used.
func DialOwnerPipeVerified(ctx context.Context) (net.Conn, error) {
	return dialVerified(ctx, OwnerPipeName, func() (uint32, error) { return serviceProcessID(DaemonServiceName) })
}

// dialVerified is DialOwnerPipeVerified with the pipe name and the service's
// process lookup as parameters, so a test can put a pipe served by another
// process, or another pid, where the real service would be.
func dialVerified(ctx context.Context, name string, serviceProcess func() (uint32, error)) (net.Conn, error) {
	before, err := serviceProcess()
	if err != nil {
		return nil, fmt.Errorf("cilockd is not running: %w (start it, or reinstall with cilock daemon install)", err)
	}
	c, err := DialOwnerPipe(ctx, name)
	if err != nil {
		return nil, err
	}
	fdc, ok := c.(interface{ Fd() uintptr })
	if !ok {
		_ = c.Close()
		return nil, fmt.Errorf("%T has no handle to read the pipe server from", c)
	}
	var server uint32
	if err := windows.GetNamedPipeServerProcessId(windows.Handle(fdc.Fd()), &server); err != nil {
		_ = c.Close()
		return nil, err
	}
	after, err := serviceProcess()
	if err != nil || server != before || server != after {
		_ = c.Close()
		return nil, fmt.Errorf("the pipe %s is served by process %d, not the cilockd service (%d, %d): refusing to send anything (%v): %w", name, server, before, after, err, ErrNotTheService)
	}
	return c, nil
}
