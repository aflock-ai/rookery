// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build unix

package esobserver

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// verifyObserver and verifyObserverFile are VerifyObserver and
// VerifyObserverFile, variables so tests run an unsigned fake.
var (
	verifyObserver     = VerifyObserver
	verifyObserverFile = VerifyObserverFile
)

// waitDelay bounds Wait once the observer has exited or been killed: a
// caller's stdin reader that never returns, or a descendant holding stdout,
// must not hold Run (os/exec's WaitDelay).
const waitDelay = 2 * time.Second

// readyTimeout bounds the wait for the ready line. Opening an ES client and
// subscribing takes milliseconds; a variable so tests shorten it.
var readyTimeout = 30 * time.Second

// Run starts the observer at path on argv, checks the running observer's
// code signature before anything runs under it, and returns its report with
// the identity that check read. stdio is handed to the observed command. A
// report that is not observed, or an observer that fails its signature
// check, is a Report whose Failures say so, never an error the caller could
// mistake for no answer: err is only for a run that could not be attempted
// at all.
func Run(path string, argv []string, stdin io.Reader, stdout, stderr io.Writer) (Observation, error) {
	rep, id, err := observe(path, argv, stdin, stdout, stderr)
	return Observation{Report: rep, Identity: id}, err
}

func observe(path string, argv []string, stdin io.Reader, stdout, stderr io.Writer) (Report, Identity, error) {
	if len(argv) == 0 {
		return Report{}, Identity{}, errors.New("esobserver: nothing to run")
	}
	// Only a file that already passes the check is handed the report socket:
	// unverified code never holds the endpoint (#14754 round 2). The running
	// pid is checked again in the handshake, so a file swapped after this
	// check cannot pass either; the race between the two is a writable
	// observer path, deferred with the rest of hostile-host hardening.
	if err := verifyObserverFile(path); err != nil {
		return Report{V: 1, Status: StatusUnavailable, Reason: fmt.Sprintf("the observer at %s failed its code-signature check: %v", path, err)}, Identity{}, nil
	}
	feed, err := stdinFile(stdin)
	if err != nil {
		return Report{}, Identity{}, err
	}
	defer feed.close()
	ours, theirs, err := reportSocket()
	if err != nil {
		return Report{}, Identity{}, err
	}
	defer func() { _ = ours.Close() }()
	cmd := exec.Command(path, append([]string{"--report-fd", "3", "--handshake", "--"}, argv...)...) // #nosec G204 -- path is the observer; its signature is checked before it runs anything
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if feed.child != nil { // a nil *os.File in the interface would not read as "no stdin"
		cmd.Stdin = feed.child
	}
	cmd.ExtraFiles = []*os.File{theirs}
	cmd.WaitDelay = waitDelay
	if err := cmd.Start(); err != nil {
		_ = theirs.Close()
		return Report{}, Identity{}, fmt.Errorf("esobserver: start %s: %w", path, err)
	}
	_ = theirs.Close()
	feed.started()
	in := bufio.NewReaderSize(ours, maxReport+1)
	id, why := handshake(cmd.Process.Pid, ours, in, nil)
	if why != "" {
		_ = cmd.Process.Kill() // it has run nothing without the go byte
		_ = cmd.Wait()
		return Report{V: 1, Status: StatusUnavailable, Reason: why}, Identity{}, nil
	}
	rep, err := Parse(in)
	_ = cmd.Wait() // its exit status is the observed command's, already in the report
	if err != nil {
		return Report{V: 1, Status: StatusFailed, Reason: err.Error()}, id, nil
	}
	return rep, id, nil
}

// reportSocket is the report channel. Both ends are close-on-exec under
// ForkLock, as os.Pipe does, so no other child cilock starts meanwhile may
// inherit either end and write a report of its own; ExtraFiles still hands
// the observer its end as fd 3. Our end is non-blocking, so the poller can
// put a deadline on the ready line.
func reportSocket() (ours, theirs *os.File, err error) {
	syscall.ForkLock.RLock()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err == nil {
		syscall.CloseOnExec(fds[0])
		syscall.CloseOnExec(fds[1])
	}
	syscall.ForkLock.RUnlock()
	if err == nil {
		err = syscall.SetNonblock(fds[0], true)
		if err != nil {
			_ = syscall.Close(fds[0])
			_ = syscall.Close(fds[1])
		}
	}
	if err != nil {
		return nil, nil, fmt.Errorf("esobserver: socketpair: %w", err)
	}
	return os.NewFile(uintptr(fds[0]), "esobs-report"), os.NewFile(uintptr(fds[1]), "esobs-report-child"), nil
}

// handshake waits for the ready line, checks the observer's signature, and
// lets the command run. It returns the identity the check read and "", or why
// not once nothing will run.
//
// The first line comes from a process nobody has verified yet, so it is
// bounded in time and in size (ReadSlice stops at the buffer), and it can
// only ever be the ready line or an explanation of why there is none.
// channel is the report connection: the socketpair end Run holds, or the
// connection Serve accepted.
type channel interface {
	io.Writer
	SetReadDeadline(time.Time) error
}

// beforeGo, when set, is a last refusal between the signature check and the
// go byte; it returns why not, or "".
func handshake(pid int, ours channel, in *bufio.Reader, beforeGo func() string) (Identity, string) {
	if why := awaitReady(ours, in); why != "" {
		return Identity{}, why
	}
	id, err := verifyObserver(pid)
	if err != nil {
		return Identity{}, fmt.Sprintf("the observer failed its code-signature check: %v", err)
	}
	if beforeGo != nil {
		if why := beforeGo(); why != "" {
			return Identity{}, why
		}
	}
	if err := ours.SetReadDeadline(time.Time{}); err != nil {
		return Identity{}, fmt.Sprintf("clear the ready-line deadline: %v", err)
	}
	if _, err := ours.Write([]byte{'g'}); err != nil {
		return Identity{}, fmt.Sprintf("start the observed run: %v", err)
	}
	return id, ""
}

// awaitReady reads the ready line, or says why there is none.
func awaitReady(ours channel, in *bufio.Reader) string {
	if err := ours.SetReadDeadline(time.Now().Add(readyTimeout)); err != nil {
		return fmt.Sprintf("bound the wait for the ready line: %v", err)
	}
	first, err := in.ReadSlice('\n')
	if err != nil {
		return fmt.Sprintf("the observer wrote no ready line: %v", err)
	}
	var ready struct {
		V     int  `json:"v"`
		Ready bool `json:"ready"`
	}
	if json.Unmarshal(first, &ready) != nil || ready.V != 1 || !ready.Ready {
		// No handshake, so nothing below is verified: whatever this line
		// claims, it is at most a reason the run was not observed.
		why := "the observer answered without the handshake"
		if rep, perr := Parse(bytes.NewReader(first)); perr == nil && rep.Reason != "" {
			why += ": " + rep.Reason
		}
		return why
	}
	return ""
}

// stdinFeed hands the observed command a real file for stdin. A caller's
// *os.File passes straight through. Any other reader is copied into a pipe
// by a goroutine Run never waits for: os/exec would copy it on a goroutine
// that Wait waits for even past WaitDelay, and a Read that never returns
// would then hold Run forever.
type stdinFeed struct {
	child  *os.File // the command's stdin; nil for none
	parent *os.File // our write end, closed when Run returns
	src    io.Reader
}

func stdinFile(stdin io.Reader) (*stdinFeed, error) {
	if stdin == nil {
		return &stdinFeed{}, nil
	}
	if f, ok := stdin.(*os.File); ok {
		return &stdinFeed{child: f}, nil
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("esobserver: stdin pipe: %w", err)
	}
	return &stdinFeed{child: r, parent: w, src: stdin}, nil
}

// started closes our copy of the child's end and starts the copy.
func (f *stdinFeed) started() {
	if f.parent == nil {
		return
	}
	_ = f.child.Close()
	go func() { _, _ = io.Copy(f.parent, f.src); _ = f.parent.Close() }()
}

// close closes what stdinFile made (never a caller's file); a second close
// of the child's end after started is harmless.
func (f *stdinFeed) close() {
	if f.parent != nil {
		_ = f.child.Close()
		_ = f.parent.Close()
	}
}
