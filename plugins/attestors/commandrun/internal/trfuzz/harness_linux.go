// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package trfuzz

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	"golang.org/x/sys/unix"
)

// errRefused marks an op the environment would not let run: a missing
// capability, a namespace the kernel or a seccomp profile forbids, a syscall
// the kernel lacks. The op is recorded as Skipped with no truth. Every other
// error is a harness failure and ends the run, so a broken run can never pass
// for a clean one with empty truth.
var errRefused = errors.New("refused by the environment")

func refused(op string, err error) error {
	return fmt.Errorf("%w: %s: %v", errRefused, op, err)
}

// isRefusal reports whether a syscall error means "not allowed or not
// available here" rather than "the harness is broken".
func isRefusal(err error) bool {
	return errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.ENOSYS) ||
		errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EXDEV)
}

// Run executes the program's ops in workspace ws and returns the ground truth
// (the files it actually read, wrote and exec'd, each with the sha256 of the
// bytes involved) and the effective op list: each op as it ran, with absolute
// paths, Skipped set when the environment refused it and Fallback set when its
// I/O went through another mechanism than its kind names. Truth is recorded
// only after the syscall it describes succeeded, from the bytes the op itself
// moved, never from a second read.
//
// ws is made absolute once. A relative ws joined again by every helper would
// name work/work/file, every op would fail, and an empty truth would read as a
// clean run (Codex, #17538). Any error that is not an environment refusal ends
// the run with that error for the same reason.
func Run(ws string, ops []Op) (Truth, []Op, error) {
	ws, err := filepath.Abs(ws)
	if err != nil {
		return Truth{}, nil, err
	}
	if err := os.MkdirAll(ws, 0o755); err != nil {
		return Truth{}, nil, err
	}
	var tr Truth
	eff := make([]Op, 0, len(ops))
	for i := range ops {
		e := ops[i]
		for _, s := range []*string{&e.Path, &e.Src, &e.Dst} {
			if *s != "" && !filepath.IsAbs(*s) {
				*s = filepath.Join(ws, *s)
			}
		}
		if err := runOp(ws, &e, &tr); err != nil {
			if !errors.Is(err, errRefused) {
				return tr, eff, fmt.Errorf("op %d (%s %s): %w", i, e.Kind, e.Path+e.Src, err)
			}
			e.Skipped = err.Error()
		}
		eff = append(eff, e)
	}
	return tr, eff, nil
}

func hashBytes(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func runOp(ws string, op *Op, tr *Truth) error {
	switch op.Kind {
	case OpWrite, OpIOUringWrite:
		return doWrite(op, tr)
	case OpTruncate, OpFallocate:
		return doResize(op, tr)
	case OpRead, OpOpen, OpPread, OpOpenat2, OpOpenByHandle, OpMmapRead, OpMmapExec, OpIOUringRead, OpIOUringOpenat:
		return doRead(op, tr)
	case OpRename, OpLink, OpSendfile, OpCopyFileRange, OpReflink:
		return doCopy(op, tr)
	case OpUnlink:
		return doUnlink(*op)
	case OpThreadReadDAG:
		return doThreadReadback(*op, tr)
	case OpForkNS, OpChroot, OpBindMount, OpOverlay:
		return doInChild(ws, op, tr)
	case OpExecScript, OpExecThenDel:
		return doExec(*op, tr)
	default:
		return fmt.Errorf("op kind %q has no implementation", op.Kind)
	}
}

// seed writes the op's content to p and records that write, so every read op
// reads bytes the program itself produced and the truth for them is known.
func seed(p string, content []byte, tr *Truth) error {
	if err := os.WriteFile(p, content, 0o644); err != nil {
		return err
	}
	tr.Writes = append(tr.Writes, FileEvent{Path: p, SHA256: hashBytes(content)})
	return nil
}

func doWrite(op *Op, tr *Truth) error {
	if op.Kind == OpIOUringWrite { // by kind, not Via: an explicit op may leave Via at its default
		op.Fallback = "io_uring not wired: write(2)"
		op.Via = ViaSyscall
	}
	return seed(op.Path, op.Content, tr)
}

// doResize exercises truncate(2) and fallocate(2). truncate writes extra bytes
// and cuts them off, so the final content is op.Content; fallocate reserves
// space with FALLOC_FL_KEEP_SIZE, which leaves the content unchanged. A
// filesystem without fallocate keeps the plain write and records the fallback.
func doResize(op *Op, tr *Truth) error {
	if op.Kind == OpTruncate {
		if err := os.WriteFile(op.Path, append(append([]byte{}, op.Content...), "-tail"...), 0o644); err != nil {
			return err
		}
		if err := unix.Truncate(op.Path, int64(len(op.Content))); err != nil {
			return err
		}
		tr.Writes = append(tr.Writes, FileEvent{Path: op.Path, SHA256: hashBytes(op.Content)})
		return nil
	}
	if err := seed(op.Path, op.Content, tr); err != nil {
		return err
	}
	f, err := os.OpenFile(op.Path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if err := unix.Fallocate(int(f.Fd()), unix.FALLOC_FL_KEEP_SIZE, 0, int64(len(op.Content))+4096); err != nil {
		if !isRefusal(err) {
			return err
		}
		op.Fallback = "fallocate: " + err.Error()
	}
	return nil
}

// doRead seeds the file, then reads all of it by the mechanism the kind names
// and records a read of the bytes that mechanism returned.
func doRead(op *Op, tr *Truth) error {
	if err := seed(op.Path, op.Content, tr); err != nil {
		return err
	}
	b, err := readBy(op)
	if err != nil {
		return err
	}
	tr.Reads = append(tr.Reads, FileEvent{Path: op.Path, SHA256: hashBytes(b), Via: op.Via})
	return nil
}

func readBy(op *Op) ([]byte, error) {
	switch op.Kind {
	case OpOpenat2:
		fd, err := unix.Openat2(unix.AT_FDCWD, op.Path, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS})
		if err != nil {
			if isRefusal(err) {
				return nil, refused("openat2", err)
			}
			return nil, err
		}
		return readFD(fd)
	case OpOpenByHandle:
		return readByHandle(op.Path)
	case OpPread:
		return preadAll(op.Path)
	case OpMmapRead:
		return mmapRead(op.Path, unix.PROT_READ)
	case OpMmapExec:
		b, err := mmapRead(op.Path, unix.PROT_READ|unix.PROT_EXEC)
		if err != nil && isRefusal(err) {
			return nil, refused("mmap PROT_EXEC", err)
		}
		return b, err
	case OpIOUringRead, OpIOUringOpenat:
		op.Fallback = "io_uring not wired: open(2)+read(2)"
		op.Via = ViaSyscall
		return os.ReadFile(op.Path)
	default:
		return os.ReadFile(op.Path)
	}
}

func readFD(fd int) ([]byte, error) {
	f := os.NewFile(uintptr(fd), "")
	defer func() { _ = f.Close() }()
	return io.ReadAll(f)
}

// readByHandle resolves the file to a handle and opens it by that handle,
// with no pathname at open time. open_by_handle_at needs CAP_DAC_READ_SEARCH,
// which Docker's default set lacks, so it is commonly refused.
func readByHandle(p string) ([]byte, error) {
	h, _, err := unix.NameToHandleAt(unix.AT_FDCWD, p, 0)
	if err != nil {
		if isRefusal(err) {
			return nil, refused("name_to_handle_at", err)
		}
		return nil, err
	}
	dir, err := unix.Open(filepath.Dir(p), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(dir) }()
	fd, err := unix.OpenByHandleAt(dir, h, unix.O_RDONLY|unix.O_CLOEXEC)
	if err != nil {
		if isRefusal(err) {
			return nil, refused("open_by_handle_at", err)
		}
		return nil, err
	}
	return readFD(fd)
}

func preadAll(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	b := make([]byte, st.Size())
	n, err := unix.Pread(int(f.Fd()), b, 0)
	if err != nil {
		return nil, err
	}
	return b[:n], nil
}

// mmapRead maps the file with prot and copies the bytes out of the mapping,
// so the read crosses mmap rather than read(2).
func mmapRead(p string, prot int) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.Size() == 0 {
		return nil, nil
	}
	m, err := unix.Mmap(int(f.Fd()), 0, int(st.Size()), prot, unix.MAP_PRIVATE)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Munmap(m) }()
	return append([]byte(nil), m...), nil
}

// doCopy writes the source, then moves its bytes to the destination by the
// mechanism the kind names. A rename or hard link moves no bytes, so it records
// no read of the source; sendfile, copy_file_range and FICLONE read the source
// in the kernel and record that read. When the kernel refuses the call
// (EXDEV, EOPNOTSUPP), the bytes go through read(2)/write(2), recorded as a
// fallback.
func doCopy(op *Op, tr *Truth) error {
	if err := seed(op.Src, op.Content, tr); err != nil {
		return err
	}
	switch op.Kind {
	case OpRename:
		if err := os.Rename(op.Src, op.Dst); err != nil {
			return err
		}
		tr.Writes = tr.Writes[:len(tr.Writes)-1] // the source name no longer exists
	case OpLink:
		_ = os.Remove(op.Dst)
		if err := os.Link(op.Src, op.Dst); err != nil {
			return err
		}
	default:
		read, written, fallback, err := kernelCopy(op.Kind, op.Src, op.Dst, op.Content)
		if err != nil {
			return err
		}
		op.Fallback = fallback
		tr.Reads = append(tr.Reads, FileEvent{Path: op.Src, SHA256: hashBytes(read)})
		tr.Writes = append(tr.Writes, FileEvent{Path: op.Dst, SHA256: hashBytes(written)})
		return nil
	}
	tr.Writes = append(tr.Writes, FileEvent{Path: op.Dst, SHA256: hashBytes(op.Content)})
	return nil
}

// kernelCopy copies src, which the op just seeded with seeded, to dst with the
// syscall kind names, and returns the bytes the copy read from src, the bytes
// now at dst, and, when the kernel refused the named syscall and
// read(2)/write(2) moved the bytes instead, the reason. A dst that is already
// src's inode (an earlier hard link) is unlinked first, so opening it with
// O_TRUNC cannot empty the source (Codex, #17538 r4). The traced process makes
// no read of src of its own beside the kernel copy, so a tracer that misses the
// copy cannot be rescued by an ordinary read (Codex, #17538 r6).
func kernelCopy(kind OpKind, src, dst string, seeded []byte) (read, written []byte, fallback string, err error) {
	in, err := os.Open(src)
	if err != nil {
		return nil, nil, "", err
	}
	defer func() { _ = in.Close() }()
	st, err := in.Stat()
	if err != nil {
		return nil, nil, "", err
	}
	if dst0, err := os.Stat(dst); err == nil && os.SameFile(st, dst0) {
		if err := os.Remove(dst); err != nil {
			return nil, nil, "", err
		}
	}
	read = seeded
	out, err := os.OpenFile(dst, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return nil, nil, "", err
	}
	defer func() { _ = out.Close() }()
	n := int(st.Size())
	var kerr error
	switch kind {
	case OpReflink:
		kerr = unix.IoctlFileClone(int(out.Fd()), int(in.Fd()))
	case OpSendfile:
		_, kerr = unix.Sendfile(int(out.Fd()), int(in.Fd()), nil, n)
	default:
		_, kerr = unix.CopyFileRange(int(in.Fd()), nil, int(out.Fd()), nil, n, 0)
	}
	if kerr != nil {
		if !isRefusal(kerr) {
			return nil, nil, "", kerr
		}
		if read, err = io.ReadAll(in); err != nil { // the fallback's own read(2) of src
			return nil, nil, "", err
		}
		if _, err := out.WriteAt(read, 0); err != nil {
			return nil, nil, "", err
		}
		fallback = string(kind) + " refused, read(2)/write(2): " + kerr.Error()
	}
	written = make([]byte, n)
	if _, err := out.ReadAt(written, 0); err != nil && n > 0 {
		return nil, nil, "", err
	}
	return read, written, fallback, nil
}

func doUnlink(op Op) error {
	if err := os.WriteFile(op.Path, op.Content, 0o644); err != nil {
		return err
	}
	return os.Remove(op.Path)
}

// doThreadReadback writes on one OS thread and reads the file back on another
// thread of the same process, the pattern that defeats a per-thread read-back
// join.
func doThreadReadback(op Op, tr *Truth) error {
	got, err := threadReadbackBytes(op.Path, op.Content)
	if err != nil {
		return err
	}
	tr.Writes = append(tr.Writes, FileEvent{Path: op.Path, SHA256: hashBytes(op.Content)})
	tr.Reads = append(tr.Reads, FileEvent{Path: op.Path, SHA256: hashBytes(got)})
	return nil
}

func threadReadbackBytes(path string, content []byte) ([]byte, error) {
	var got []byte
	_, _, err := threadReadbackWith(path, content, &got)
	return got, err
}

// threadReadback runs the write and the read-back and returns the two thread
// ids. The writer stays locked to its thread until the reader has finished, so
// the reader can never be scheduled onto it; a run where the ids still match
// is an error, never same-thread I/O counted as cross-thread (Codex, #17538 r3).
func threadReadback(path string, content []byte) (writer, reader int, err error) {
	var got []byte
	return threadReadbackWith(path, content, &got)
}

func threadReadbackWith(path string, content []byte, got *[]byte) (writer, reader int, err error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	writer = unix.Gettid()
	if err := os.WriteFile(path, content, 0o644); err != nil {
		return writer, 0, err
	}
	type res struct {
		tid int
		b   []byte
		err error
	}
	ch := make(chan res, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		b, err := os.ReadFile(path)
		ch <- res{unix.Gettid(), b, err}
	}()
	r := <-ch
	if r.err != nil {
		return writer, r.tid, r.err
	}
	if r.tid == writer {
		return writer, r.tid, fmt.Errorf("thread read-back ran on the writer's thread %d", writer)
	}
	*got = r.b
	return writer, r.tid, nil
}

// doExec writes a #! script, execs it, and records an exec of the bytes on
// disk. OpExecThenDel unlinks the file while the child runs.
func doExec(op Op, tr *Truth) error {
	if err := os.WriteFile(op.Path, op.Content, 0o755); err != nil {
		return err
	}
	// WriteFile keeps the mode of a file that already exists, and generated
	// names collide: make it executable explicitly (Codex, #17538 r2).
	if err := os.Chmod(op.Path, 0o755); err != nil {
		return err
	}
	tr.Writes = append(tr.Writes, FileEvent{Path: op.Path, SHA256: hashBytes(op.Content)})
	cmd := exec.Command(op.Path)
	if err := cmd.Start(); err != nil {
		return err
	}
	if op.Kind == OpExecThenDel {
		if err := os.Remove(op.Path); err != nil {
			return err
		}
		tr.Writes = tr.Writes[:len(tr.Writes)-1] // gone: no product to expect
	}
	_ = cmd.Wait() // a #! script whose file vanished may fail; the exec happened
	tr.Execs = append(tr.Execs, FileEvent{Path: op.Path, SHA256: hashBytes(op.Content)})
	return nil
}
