// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build darwin || linux

package esobserver

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"time"
)

// acceptTimeout bounds the wait for the box's observer to connect back;
// livenessProbe is how long the last check waits to see the observer still
// blocked on the go byte. Variables so tests shorten them.
var (
	acceptTimeout = 30 * time.Second
	livenessProbe = 50 * time.Millisecond
)

// Serve is Run for the box (macos-es-observer.md section 13 (c), PR 5b):
// launchd, not cilock, starts the observer, which connects back to ln with
// --report-socket. A connection whose peer is not jobPID, the box job's pid
// as launchd reports it, is closed and Serve keeps waiting: only the job can
// be the observer, and anything else could be a process that raced it to
// the socket. The job's connection gets Run's handshake: the ready line, the
// code-signature check on that pid, a last check that the observer is still
// connected and silent, then the go byte. As with Run, an observer that
// never connects or fails a check is an unavailable Report, never an error.
func Serve(ln *net.UnixListener, jobPID int) (Observation, error) {
	if jobPID < 1 {
		return Observation{}, errors.New("esobserver: no box job pid to accept")
	}
	if err := ln.SetDeadline(time.Now().Add(acceptTimeout)); err != nil {
		return Observation{}, fmt.Errorf("esobserver: bound the wait for the observer: %w", err)
	}
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			return unavailable(fmt.Sprintf("the box's observer never connected: %v", err)), nil
		}
		if pid, err := peerPID(c); err != nil || pid != jobPID {
			_ = c.Close() // not the box job: refuse it and keep waiting
			continue
		}
		return serveConn(c, jobPID), nil
	}
}

func serveConn(c *net.UnixConn, pid int) Observation {
	defer func() { _ = c.Close() }()
	in := bufio.NewReaderSize(c, maxReport+1)
	cdhash, why := handshake(pid, c, in, func() string { return stillWaiting(c, in) })
	if why != "" {
		return unavailable(why) // closing without the byte: the observer runs nothing
	}
	rep, err := Parse(in)
	if err != nil {
		return Observation{Report: Report{V: 1, Status: StatusFailed, Reason: err.Error()}, CDHash: cdhash}
	}
	return Observation{Report: rep, CDHash: cdhash}
}

// stillWaiting says why not to send the go byte, or "": the observer must
// still hold the connection and have written nothing since its ready line.
// A peer gone by now could have been replaced under its pid after the
// signature check read it; one that has spoken is not following the
// protocol.
func stillWaiting(c *net.UnixConn, in *bufio.Reader) string {
	if err := c.SetReadDeadline(time.Now().Add(livenessProbe)); err != nil {
		return fmt.Sprintf("bound the liveness check: %v", err)
	}
	_, err := in.Peek(1)
	var ne net.Error
	switch {
	case err == nil:
		return "the observer wrote again before the go byte"
	case errors.As(err, &ne) && ne.Timeout():
		return ""
	default:
		return fmt.Sprintf("the observer went away before the go byte: %v", err)
	}
}

func unavailable(why string) Observation {
	return Observation{Report: Report{V: 1, Status: StatusUnavailable, Reason: why}}
}

// peerPID is the pid of the process at the other end of c, from the kernel.
var peerPID = kernelPeerPID
