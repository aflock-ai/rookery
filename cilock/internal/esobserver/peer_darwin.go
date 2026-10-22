// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build darwin

package esobserver

import (
	"net"

	"golang.org/x/sys/unix"
)

// kernelPeerPID reads LOCAL_PEERPID: the pid of the process that connected.
// M4 and M4b (cilockd-node-everywhere.md section 8.1) measured that the
// peer of a connect is the connecting process, with its own pid.
func kernelPeerPID(c *net.UnixConn) (int, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var pid int
	var serr error
	if err := rc.Control(func(fd uintptr) {
		pid, serr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID) // #nosec G115 -- an fd fits an int
	}); err != nil {
		return 0, err
	}
	return pid, serr
}
