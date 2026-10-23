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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	ne "github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"golang.org/x/sys/unix"
)

// Deadlines (§5.4): 30 s to read the request, 120 s for job_end, which will
// sign, timestamp and upload once P7 exists.
const (
	readDeadline   = 30 * time.Second
	answerDeadline = 120 * time.Second
	maxConns       = 64
)

// Server accepts runner connections: admission first, then one request line
// with its descriptors, then one answer line.
type Server struct {
	Admission Admitter
	Jobs      *Jobs
	// Log, when set, receives every admitted request and its answer.
	Log *CallLog
}

// Serve answers connections on ln until ctx ends.
func (s *Server) Serve(ctx context.Context, ln *net.UnixListener) error {
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	sem := make(chan struct{}, maxConns)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		select {
		case sem <- struct{}{}:
		default:
			_ = c.Close() // over the cap: the runner reads no answer, which is a refusal
			continue
		}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			s.serveConn(ctx, c)
		}()
	}
}

func (s *Server) serveConn(ctx context.Context, c *net.UnixConn) {
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(readDeadline))
	peer, err := peerOf(c)
	if err == nil {
		err = s.Admission.Admit(ctx, peer)
	}
	if err != nil {
		writeAnswer(c, refusal(ne.RefuseRunnerPeer, "this socket answers only the enrolled runner unit's main process"))
		// The decision read nothing; reading what the peer already sent
		// lets the refusal arrive instead of a reset. Bounded and discarded.
		_ = c.CloseWrite()
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.Copy(io.Discard, io.LimitReader(c, ne.RunnerLineCap+1))
		return
	}
	line, fds, err := readRequest(c)
	if err != nil {
		closeAll(fds)
		writeAnswer(c, refusal(ne.RefuseRunnerRequest, "the request could not be read as one line of at most 1 MiB with at most 64 descriptors"))
		return
	}
	_ = c.SetDeadline(time.Now().Add(answerDeadline))
	var digests []string
	if s.Log != nil {
		dctx, cancel := context.WithDeadline(ctx, time.Now().Add(answerDeadline))
		digests = s.Log.digests(dctx, fds)
		cancel()
	}
	ans := s.Jobs.Handle(Request{Line: line, FDs: fds})
	writeAnswer(c, ans)
	if s.Log != nil {
		s.Log.record(peer.PID, line, ans, digests)
	}
}

func writeAnswer(c net.Conn, ans any) {
	b, err := json.Marshal(ans)
	if err != nil {
		return
	}
	_, _ = c.Write(append(b, '\n'))
}

func peerOf(c *net.UnixConn) (Peer, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return Peer{}, err
	}
	var cred *unix.Ucred
	var serr error
	if err := raw.Control(func(fd uintptr) {
		cred, serr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) // #nosec G115 -- a socket fd fits an int
	}); err != nil {
		return Peer{}, err
	}
	if serr != nil {
		return Peer{}, serr
	}
	return Peer{PID: int(cred.Pid), UID: int(cred.Uid)}, nil
}

// readRequest reads up to the first newline. Descriptors may arrive with any
// of the reads; every one received is returned, so the caller closes them
// even on an error.
func readRequest(c *net.UnixConn) ([]byte, []*os.File, error) {
	var line []byte
	var fds []*os.File
	buf := make([]byte, 64<<10)
	oob := make([]byte, unix.CmsgSpace(ne.RunnerMaxDescriptors*4))
	for {
		n, oobn, flags, _, err := c.ReadMsgUnix(buf, oob)
		got, perr := rights(oob[:oobn])
		fds = append(fds, got...)
		line = append(line, buf[:n]...)
		switch {
		case perr != nil:
			return nil, fds, perr
		case flags&unix.MSG_CTRUNC != 0:
			return nil, fds, errors.New("descriptors were truncated")
		case len(fds) > ne.RunnerMaxDescriptors:
			return nil, fds, errors.New("too many descriptors")
		case len(line) > ne.RunnerLineCap+1:
			return nil, fds, errors.New("request is over the line cap")
		}
		if i := bytes.IndexByte(line, '\n'); i >= 0 {
			if i != len(line)-1 {
				return nil, fds, errors.New("data after the request line")
			}
			return line[:i], fds, nil
		}
		if err != nil || n == 0 {
			return nil, fds, errors.New("the connection ended before a full line")
		}
	}
}

func rights(oob []byte) ([]*os.File, error) {
	if len(oob) == 0 {
		return nil, nil
	}
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return nil, err
	}
	var out []*os.File
	for _, m := range msgs {
		ints, err := unix.ParseUnixRights(&m)
		if err != nil {
			return out, err
		}
		for _, fd := range ints {
			out = append(out, os.NewFile(uintptr(fd), "subject"))
		}
	}
	return out, nil
}

func closeAll(fds []*os.File) {
	for _, f := range fds {
		_ = f.Close()
	}
}

// HostProc reads the host's /proc.
type HostProc struct{}

// StartTime is field 22 of /proc/<pid>/stat, counted after the last ')' so
// a command name with spaces or parentheses cannot shift it.
func (HostProc) StartTime(pid int) (string, error) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return "", err
	}
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return "", errors.New("stat has no command name")
	}
	fields := strings.Fields(string(b[i+1:]))
	if len(fields) < 20 {
		return "", errors.New("stat is too short")
	}
	return fields[19], nil
}

// Cgroup is the path of a unified-hierarchy process: exactly one 0:: line.
func (HostProc) Cgroup(pid int) (string, error) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cgroup")
	if err != nil {
		return "", err
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "0::") {
		return "", errors.New("not a single cgroup v2 line")
	}
	return strings.TrimPrefix(lines[0], "0::"), nil
}

// digestCap is the largest descriptor the call log hashes. The log is a
// diagnostic for the e2e harnesses; it never holds a handler longer than
// its own deadline (Codex on #15216).
const digestCap = 256 << 20

// digests hashes each regular descriptor of at most digestCap bytes with
// ReadAt, so the file offset a later reader starts from is unchanged, and
// stops at ctx's deadline. A descriptor it does not hash is "".
func (l *CallLog) digests(ctx context.Context, fds []*os.File) []string {
	out := make([]string, 0, len(fds))
	for _, f := range fds {
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() || st.Size() > digestCap || ctx.Err() != nil {
			out = append(out, "")
			continue
		}
		h := sha256.New()
		if _, err := io.Copy(h, ctxReader{ctx: ctx, r: io.NewSectionReader(f, 0, st.Size())}); err != nil {
			out = append(out, "")
			continue
		}
		out = append(out, hex.EncodeToString(h.Sum(nil)))
	}
	return out
}

// ctxReader stops reading once ctx ends.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}
