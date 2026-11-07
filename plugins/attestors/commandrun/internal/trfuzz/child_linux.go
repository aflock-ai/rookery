// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package trfuzz

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// childEnv carries a child request. A child is this same binary re-exec'd
// (os.Executable), so namespace, mount and chroot ops run in a real separate
// process the tracer has to follow, and the parent's own mount table and root
// are never changed.
const childEnv = "TRFUZZ_CHILD"

type childReq struct {
	Mode    string // read, bind, overlay
	Path    string // read: the file; bind: the file name inside the mount
	Src     string // bind: source dir
	Dst     string // bind: target dir; overlay: the dir the child mounts a tmpfs on
	Content []byte `json:",omitempty"` // overlay: the lower layer file's bytes
}

type childResp struct {
	Path    string `json:"path"`
	SHA256  string `json:"sha256"`
	Refused string `json:"refused,omitempty"`
	Err     string `json:"err,omitempty"`
}

// ChildMain serves a child request when this process was started as one, and
// reports whether it did. The binary's main (and a test binary's TestMain)
// calls it first and returns at once when it is true.
func ChildMain() bool {
	raw := os.Getenv(childEnv)
	if raw == "" {
		return false
	}
	var req childReq
	resp := childResp{}
	if err := json.Unmarshal([]byte(raw), &req); err != nil {
		resp.Err = err.Error()
	} else {
		resp = serveChild(req)
	}
	b, _ := json.Marshal(resp)
	_, _ = os.Stdout.Write(b)
	return true
}

func serveChild(req childReq) childResp {
	switch req.Mode {
	case "bind", "overlay":
		// New mount namespace: make every mount private first, so the bind or
		// overlay never propagates back to the parent or the host.
		if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
			return childResp{Refused: "make-private: " + err.Error()}
		}
		if req.Mode == "bind" {
			if err := unix.Mount(req.Src, req.Dst, "", unix.MS_BIND, ""); err != nil {
				return childResp{Refused: "bind mount: " + err.Error()}
			}
			req.Path = filepath.Join(req.Dst, req.Path)
			break
		}
		// An overlay upper dir cannot sit on overlayfs (a container's root):
		// build all four layers on a tmpfs this namespace mounts itself.
		if err := unix.Mount("tmpfs", req.Dst, "tmpfs", 0, "size=4m"); err != nil {
			return childResp{Refused: "tmpfs mount: " + err.Error()}
		}
		lower := filepath.Join(req.Dst, "lower")
		merged := filepath.Join(req.Dst, "merged")
		for _, d := range []string{lower, filepath.Join(req.Dst, "upper"), filepath.Join(req.Dst, "work"), merged} {
			if err := os.Mkdir(d, 0o755); err != nil {
				return childResp{Err: err.Error()}
			}
		}
		if err := os.WriteFile(filepath.Join(lower, "f"), req.Content, 0o644); err != nil {
			return childResp{Err: err.Error()}
		}
		opts := "lowerdir=" + lower + ",upperdir=" + filepath.Join(req.Dst, "upper") + ",workdir=" + filepath.Join(req.Dst, "work")
		if err := unix.Mount("overlay", merged, "overlay", 0, opts); err != nil {
			return childResp{Refused: "overlay mount: " + err.Error()}
		}
		req.Path = filepath.Join(merged, "f")
	}
	b, err := os.ReadFile(req.Path)
	if err != nil {
		return childResp{Err: err.Error()}
	}
	return childResp{Path: req.Path, SHA256: hashBytes(b)}
}

// runChild starts this binary as a child serving req, with attr applied
// (namespaces, chroot), and returns its answer. A clone or chroot the kernel
// refuses, or a mount the child was refused, comes back as errRefused.
func runChild(req childReq, exe string, attr *syscall.SysProcAttr) (childResp, error) {
	b, err := json.Marshal(req)
	if err != nil {
		return childResp{}, err
	}
	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), childEnv+"="+string(b))
	cmd.SysProcAttr = attr
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		if isRefusal(err) {
			return childResp{}, refused("start child", err)
		}
		return childResp{}, fmt.Errorf("child: %w (stdout %q)", err, out.String())
	}
	var resp childResp
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		return childResp{}, fmt.Errorf("child answer %q: %w", out.String(), err)
	}
	if resp.Refused != "" {
		return resp, refused("child", errors.New(resp.Refused))
	}
	if resp.Err != "" {
		return resp, errors.New("child: " + resp.Err)
	}
	return resp, nil
}

// nsAttr asks for new pid and mount namespaces, plus a user namespace mapping
// the caller to root in it when the caller is not already root.
func nsAttr(extra uintptr) *syscall.SysProcAttr {
	a := &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNS | extra}
	if os.Geteuid() != 0 {
		a.Cloneflags |= syscall.CLONE_NEWUSER
		a.UidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}}
		a.GidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}}
	}
	return a
}

// doInChild runs a namespace, chroot, bind-mount or overlay read in a child and
// records the read under the name the child opened, with the file's other
// names as aliases (the tracer may record either; the digest must match).
func doInChild(ws string, op *Op, tr *Truth) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	base := op.Path
	switch op.Kind {
	case OpForkNS:
		if err := seed(base, op.Content, tr); err != nil {
			return err
		}
		resp, err := runChild(childReq{Mode: "read", Path: base}, exe, nsAttr(syscall.CLONE_NEWPID))
		if err != nil {
			return err
		}
		tr.Reads = append(tr.Reads, FileEvent{Path: resp.Path, SHA256: resp.SHA256})
		return nil
	case OpBindMount:
		src, dst := base+".src", base+".bind"
		if err := mkdirs(src, dst); err != nil {
			return err
		}
		if err := seed(filepath.Join(src, "f"), op.Content, tr); err != nil {
			return err
		}
		resp, err := runChild(childReq{Mode: "bind", Path: "f", Src: src, Dst: dst}, exe, nsAttr(0))
		if err != nil {
			return err
		}
		tr.Reads = append(tr.Reads, FileEvent{Path: resp.Path, Aliases: []string{filepath.Join(src, "f")}, SHA256: resp.SHA256})
		return nil
	case OpOverlay:
		dir := base + ".ovl"
		if err := mkdirs(dir); err != nil {
			return err
		}
		resp, err := runChild(childReq{Mode: "overlay", Dst: dir, Content: op.Content}, exe, nsAttr(0))
		if err != nil {
			return err
		}
		tr.Reads = append(tr.Reads, FileEvent{Path: resp.Path, Aliases: []string{filepath.Join(dir, "lower", "f")}, SHA256: resp.SHA256})
		return nil
	case OpChroot:
		root := base + ".root"
		if err := mkdirs(root); err != nil {
			return err
		}
		if err := seed(filepath.Join(root, "f"), op.Content, tr); err != nil {
			return err
		}
		self, err := os.ReadFile(exe)
		if err != nil {
			return err
		}
		inner := filepath.Join(root, "trfuzz-child")
		if err := os.WriteFile(inner, self, 0o755); err != nil {
			return err
		}
		tr.Writes = append(tr.Writes, FileEvent{Path: inner, SHA256: hashBytes(self)})
		attr := &syscall.SysProcAttr{Chroot: root}
		if os.Geteuid() != 0 {
			attr = nsAttr(0)
			attr.Chroot = root
		}
		resp, err := runChild(childReq{Mode: "read", Path: "/f"}, "/trfuzz-child", attr)
		if err != nil {
			return err
		}
		host := filepath.Join(root, "f")
		tr.Reads = append(tr.Reads, FileEvent{Path: host, Aliases: []string{resp.Path}, SHA256: resp.SHA256})
		tr.Execs = append(tr.Execs, FileEvent{Path: inner, Aliases: []string{"/trfuzz-child"}, SHA256: hashBytes(self)})
		return nil
	}
	return fmt.Errorf("doInChild: kind %s", op.Kind)
}

func mkdirs(dirs ...string) error {
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	return nil
}
