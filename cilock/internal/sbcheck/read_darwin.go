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

//go:build darwin

package sbcheck

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Reading is the reader's one line: the pid it read and one answer per
// check, in the order asked.
type Reading struct {
	Nonce   string   `json:"nonce"` // the go line's nonce, echoed
	PID     int      `json:"pid"`
	Answers []Answer `json:"answers"`
}

// Answer is sandbox_check's result for one check, as the kernel gave it: 0
// allowed, 1 denied or not evaluated (M2), with errno.
type Answer struct {
	Operation string `json:"operation"` // "-" for "is pid sandboxed"
	Path      string `json:"path,omitempty"`
	Result    int    `json:"result"`
	Errno     int    `json:"errno"`
}

// Input bounds: the reader takes at most maxChecks checks (src/sbcheck.c),
// and Read refuses a check longer than maxCheckBytes.
const (
	maxChecks     = 64
	maxCheckBytes = 1024 // PATH_MAX, the operation and '=' included
)

// maxReadingBytes bounds the reader's output: maxChecks answers, each a
// path JSON-escaped at worst six bytes per input byte (\u00XX) plus the
// answer's members, and the nonce and pid around them.
const maxReadingBytes = maxChecks*(6*maxCheckBytes+128) + 256

// Read runs the embedded reader on pid (macos-es-observer.md section 13.4).
// Each check is "-", "<operation>" or "<operation>=<path>". It writes the
// reader into a fresh directory only this uid can write, starts it, and
// while it is blocked on stdin holds the running process to ReaderCDHash
// with CS_VALID and CS_RUNTIME. Only then does it send the go byte. The
// child is unreaped until Wait, so its pid cannot name another process
// across the check. Read decides nothing about pid: it returns what the
// kernel answered, and the M2 rules are the caller's.
//
// Trust boundary (section 13.4): root and the node uid are trusted. Only
// they can write the directory, so only they can stage code at the path
// before admit, and such code can relay the genuine reader's output and
// edit it. No output check prevents that, and none is meant to: the node
// uid holds the signing key and can forge a receipt without the reader.
// The checks here hold the reading against other uids and a replaced file;
// the nonce and pipe rules are defense in depth against cruder swaps.
func Read(ctx context.Context, pid int, checks []string) (Reading, error) {
	return read(ctx, Reader, ReaderCDHash, pid, checks)
}

// checkInput holds a reading to the input bounds maxReadingBytes assumes.
func checkInput(pid int, checks []string) error {
	if pid < 1 || len(checks) == 0 || len(checks) > maxChecks {
		return fmt.Errorf("sbcheck: want a pid and 1 to %d checks", maxChecks)
	}
	for _, c := range checks {
		if c == "" || len(c) > maxCheckBytes {
			return fmt.Errorf("sbcheck: check of %d bytes, want 1 to %d", len(c), maxCheckBytes)
		}
	}
	return nil
}

// stage writes blob as an executable in a fresh directory only this uid can
// write (0700). That mode is the trust boundary of section 13.4.
func stage(blob []byte) (dir, exe string, err error) {
	dir, err = os.MkdirTemp("", "cilock-sbcheck-")
	if err != nil {
		return "", "", err
	}
	exe = filepath.Join(dir, "cilock-sbcheck")
	if err := os.WriteFile(exe, blob, 0o500); err != nil { // #nosec G306 -- an executable in this uid's 0700 directory
		return dir, "", err
	}
	return dir, exe, nil
}

func read(ctx context.Context, blob []byte, pin string, pid int, checks []string) (Reading, error) {
	if err := checkInput(pid, checks); err != nil {
		return Reading{}, err
	}
	dir, exe, err := stage(blob)
	if dir != "" {
		defer func() { _ = os.RemoveAll(dir) }()
	}
	if err != nil {
		return Reading{}, err
	}
	cmd := exec.CommandContext(ctx, exe, append([]string{strconv.Itoa(pid)}, checks...)...) // #nosec G204 -- the embedded reader, held to its pin below
	cmd.Env = []string{}
	// The node owns the output pipe, so Wait never waits on a copy, and it
	// can see who wrote what, when.
	outR, outW, err := os.Pipe()
	if err != nil {
		return Reading{}, err
	}
	defer func() { _ = outR.Close() }()
	cmd.Stdout = outW
	stdin, err := cmd.StdinPipe()
	if err != nil {
		_ = outW.Close()
		return Reading{}, err
	}
	// Start returns once the child has exec'd, so csops below reads the
	// reader's image, not the node's.
	err = cmd.Start()
	_ = outW.Close()
	if err != nil {
		return Reading{}, err
	}
	refuse := func(err error) (Reading, error) {
		_ = cmd.Process.Kill()
		_ = stdin.Close()
		_ = cmd.Wait()
		return Reading{}, err
	}
	pollPin(cmd.Process.Pid, pin)
	if err := admit(cmd.Process.Pid, pin); err != nil {
		return refuse(err)
	}
	// Defense in depth, not a boundary (see Read): the reader writes nothing
	// before go, so a byte now came from whatever ran at the path first.
	if n, err := quiet(outR); n > 0 || err != nil {
		return refuse(fmt.Errorf("sbcheck: %d bytes on the reader's output before go (%v)", n, err))
	}
	var n [16]byte
	if _, err := rand.Read(n[:]); err != nil {
		return refuse(err)
	}
	nonce := hex.EncodeToString(n[:])
	out, err := run(cmd, stdin, outR, nonce)
	if err != nil {
		return Reading{}, err
	}
	r, err := parse(out, pid, checks)
	if err != nil {
		return Reading{}, err
	}
	// Defense in depth, not a boundary (see Read): the nonce refuses a
	// reading staged before go or replayed from another run. A node-uid
	// relay that forwards the genuine line can still carry it.
	if r.Nonce != nonce {
		return Reading{}, errors.New("sbcheck: the reading does not carry this run's nonce")
	}
	return r, nil
}

// run lets the admitted reader answer and returns what it wrote. It reads
// while the reader runs: a long reading can fill the pipe, and a reader
// blocked writing would never exit (Codex on #15551). If the reading ends
// first, past its bound or on an error, the reader is killed and reaped
// before run returns, since nothing reads its pipe any more. Once the
// reader has exited its end is closed, so EOF must follow within
// outputGrace, or a process that still holds the pipe (one a swapped image
// forked) could be writing into the reading.
func run(cmd *exec.Cmd, stdin io.WriteCloser, outR *os.File, nonce string) ([]byte, error) {
	type drained struct {
		out []byte
		err error
	}
	if err := outR.SetReadDeadline(time.Time{}); err != nil { // quiet's deadline
		return nil, err
	}
	got := make(chan drained, 1)
	go func() {
		out, err := drain(outR, maxReadingBytes)
		got <- drained{out, err}
	}()
	waited := make(chan error, 1)
	_, werr := stdin.Write([]byte("g" + nonce)) // one write, within PIPE_BUF
	_ = stdin.Close()
	go func() { waited <- cmd.Wait() }()
	select {
	case d := <-got:
		if d.err != nil {
			_ = cmd.Process.Kill()
			<-waited
			return nil, d.err
		}
		// EOF while the reader runs: it closed its output; it must still exit cleanly.
		if err := errors.Join(werr, <-waited); err != nil {
			return nil, fmt.Errorf("sbcheck: the reader: %w", err)
		}
		return d.out, nil
	case err := <-waited:
		if err := errors.Join(werr, err); err != nil {
			_ = outR.SetReadDeadline(time.Now())
			<-got
			return nil, fmt.Errorf("sbcheck: the reader: %w", err)
		}
	}
	_ = outR.SetReadDeadline(time.Now().Add(outputGrace))
	d := <-got
	return d.out, d.err
}

// admitPoll is a test seam, 0 in production: how long read waits for the
// child to run the pinned image before admit, so a test of a swapped image
// that execs the genuine reader reaches the output checks.
var admitPoll time.Duration

func pollPin(pid int, pin string) {
	for end := time.Now().Add(admitPoll); time.Now().Before(end); time.Sleep(time.Millisecond) {
		if h, err := ProcessCDHash(pid); err == nil && h == pin {
			return
		}
	}
}

// outputGrace bounds the wait for EOF once the reader has exited: its own
// end closed with it, so only another holder keeps the pipe open.
const outputGrace = 2 * time.Second

// quiet is how many bytes r holds now. A deadline already past fails
// before the read is tried, so it waits a moment instead.
func quiet(r *os.File) (int, error) {
	if err := r.SetReadDeadline(time.Now().Add(10 * time.Millisecond)); err != nil {
		return 0, err
	}
	var b [1]byte
	n, err := r.Read(b[:])
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return n, nil
	}
	if n == 0 && err == nil {
		err = errors.New("read returned nothing")
	}
	return n, err
}

// drain reads r to EOF, refusing more than limit bytes, and a pipe still
// open when r's read deadline passes: someone else holds it.
func drain(r *os.File, limit int) ([]byte, error) {
	out, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	switch {
	case errors.Is(err, os.ErrDeadlineExceeded):
		return nil, errors.New("sbcheck: the reader's output is still held open by another process")
	case err != nil:
		return nil, err
	case len(out) > limit:
		return nil, errors.New("sbcheck: reader output exceeds its bound")
	}
	return out, nil
}

// admit holds the live process pid to the pinned cdhash, valid and with the
// hardened runtime, which a same-uid task_for_pid cannot patch (13.4).
func admit(pid int, pin string) error {
	got, err := ProcessCDHash(pid)
	if err != nil || got != pin {
		return fmt.Errorf("sbcheck: pid %d runs cdhash %q, not the pinned reader %s (%v)", pid, got, pin, err)
	}
	st, err := ProcessStatus(pid)
	if want := uint32(CSValid | CSRuntime); err != nil || st&want != want {
		return fmt.Errorf("sbcheck: reader pid %d status %#x lacks CS_VALID|CS_RUNTIME (%v)", pid, st, err)
	}
	return nil
}

// parse takes the reader's one line only if it answers exactly the checks
// asked, in order, for the pid asked.
func parse(out []byte, pid int, checks []string) (Reading, error) {
	line, rest, ok := bytes.Cut(out, []byte("\n"))
	if !ok || len(rest) != 0 {
		return Reading{}, errors.New("sbcheck: want exactly one line")
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	var r Reading
	if err := dec.Decode(&r); err != nil {
		return Reading{}, fmt.Errorf("sbcheck: %w", err)
	}
	if dec.More() || dec.InputOffset() != int64(len(line)) {
		return Reading{}, errors.New("sbcheck: bytes after the reading's object")
	}
	if r.PID != pid || len(r.Answers) != len(checks) {
		return Reading{}, fmt.Errorf("sbcheck: %d answers for pid %d, asked %d for pid %d", len(r.Answers), r.PID, len(checks), pid)
	}
	for i, c := range checks {
		op, path, _ := strings.Cut(c, "=")
		if a := r.Answers[i]; a.Operation != op || a.Path != path {
			return Reading{}, fmt.Errorf("sbcheck: answer %d is %s %q, asked %q", i, a.Operation, a.Path, c)
		}
	}
	return r, nil
}
