// Copyright 2026 The Witness Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package commandrun

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"

	"github.com/aflock-ai/rookery/attestation/filecap"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/fanotify"
	"golang.org/x/sys/unix"
)

// enterMountNS is the namespace step maybeStartFanotify uses; a variable so
// tests can run the arming logic without unsharing anything.
var enterMountNS = enterBuildMountNS

// enterBuildMountNS gives the build a mount namespace of its own, so the
// fanotify permission marks can be mount marks that only the build's opens
// reach. A stalled handler then blocks the build, never the host.
//
// It locks the calling goroutine to its OS thread and moves that thread into
// a new mount namespace: a copy of the current one, made a slave so mounts
// the build makes do not propagate back. It returns the mount points of that
// namespace to mark and leave. The build must be forked from this thread
// before leave is called (Go forks on the calling thread, so the child
// inherits the namespace); leave then moves the thread back to the original
// namespace, root and working directory, and reports any of the three it
// could not restore. The thread stays locked to the goroutine
// for good: its fs_struct is no longer shared with the other threads, so it
// must not be handed back to the scheduler.
//
// mountinfo is read from /proc/thread-self, not /proc/self: the latter is the
// thread-group leader's view, which is still the host namespace.
func enterBuildMountNS() (mounts []string, leave func() error, err error) {
	runtime.LockOSThread()
	// Probe the capabilities leave needs before unsharing: unshare needs only
	// CAP_SYS_ADMIN, so without this a host holding that alone enters the
	// namespace and cannot return, which stops the run (#18310).
	eff, err := threadEffectiveCaps()
	if err != nil {
		runtime.UnlockOSThread()
		return nil, nil, fmt.Errorf("read this thread's capabilities: %w", err)
	}
	if missing := missingRestoreCaps(eff); len(missing) > 0 {
		runtime.UnlockOSThread()
		return nil, nil, fmt.Errorf("leaving a private mount namespace needs CAP_SYS_ADMIN and CAP_SYS_CHROOT; missing %s",
			strings.Join(missing, ", "))
	}
	orig, err := unix.Open("/proc/thread-self/ns/mnt", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		runtime.UnlockOSThread()
		return nil, nil, fmt.Errorf("open mount namespace: %w", err)
	}
	closeAll := func(fds ...int) {
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
	}
	root, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		closeAll(orig)
		runtime.UnlockOSThread()
		return nil, nil, fmt.Errorf("open root directory: %w", err)
	}
	cwd, err := unix.Open(".", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		closeAll(orig, root)
		runtime.UnlockOSThread()
		return nil, nil, fmt.Errorf("open working directory: %w", err)
	}
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		closeAll(orig, root, cwd)
		runtime.UnlockOSThread()
		return nil, nil, fmt.Errorf("unshare mount namespace: %w", err)
	}

	var once sync.Once
	var leaveErr error
	leave = func() error {
		once.Do(func() {
			leaveErr = restoreThreadFS(kernelThreadFS, orig, root, cwd)
			closeAll(orig, root, cwd)
		})
		return leaveErr
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_SLAVE, ""); err != nil {
		return nil, nil, errors.Join(fmt.Errorf("make build mounts slave: %w", err), leave())
	}
	info, err := os.ReadFile("/proc/thread-self/mountinfo")
	if err != nil {
		return nil, nil, errors.Join(fmt.Errorf("read build mountinfo: %w", err), leave())
	}
	return fanotify.MountPointsToMark(info), leave, nil
}

// threadFSOps are the calls that put a thread's filesystem state back; a
// variable set so a test can check the order without a kernel.
type threadFSOps struct {
	setns  func(nsfd int) error
	fchdir func(fd int) error
	chroot func(path string) error
}

var kernelThreadFS = threadFSOps{
	setns:  func(nsfd int) error { return unix.Setns(nsfd, unix.CLONE_NEWNS) },
	fchdir: unix.Fchdir,
	chroot: unix.Chroot,
}

// errThreadNotRestored marks a failure to put the arming thread's namespace,
// root or working directory back. Unlike every other namespace error it is
// never a reason to carry on without fanotify: the thread itself is wrong, so
// the run must stop.
var errThreadNotRestored = errors.New("cilock's thread could not be restored")

// restoreThreadFS moves the thread back into the mount namespace ns, then
// restores its root and working directory, which setns resets to the
// namespace's root. When cilock runs chrooted that root is not its own, and a
// thread left there would read absolute paths outside cilock's root. Every
// step must succeed; the first failure is returned.
func restoreThreadFS(ops threadFSOps, ns, root, cwd int) error {
	if err := ops.setns(ns); err != nil {
		return fmt.Errorf("%w: re-enter mount namespace: %w", errThreadNotRestored, err)
	}
	if err := ops.fchdir(root); err != nil {
		return fmt.Errorf("%w: return to root directory: %w", errThreadNotRestored, err)
	}
	if err := ops.chroot("."); err != nil {
		return fmt.Errorf("%w: restore root directory: %w", errThreadNotRestored, err)
	}
	if err := ops.fchdir(cwd); err != nil {
		return fmt.Errorf("%w: restore working directory: %w", errThreadNotRestored, err)
	}
	return nil
}

// buildRootName is the name readlink of /proc/self/fd gives, on cilock's own
// threads, to the calling thread's root directory. maybeStartFanotify calls
// it on the arming thread, inside the build's mount namespace, where that
// root is the build's (fanotify.Handler.SetBuildRoot). The readlink runs on
// another goroutine: one never runs on a thread locked to another goroutine,
// so it runs on a thread with cilock's root, from which the handler's
// readlinks run too.
func buildRootName() (string, error) {
	fd, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", fmt.Errorf("open the build's root directory: %w", err)
	}
	defer func() { _ = unix.Close(fd) }()
	type named struct {
		name string
		err  error
	}
	ch := make(chan named, 1)
	go func() {
		n, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
		ch <- named{n, err}
	}()
	r := <-ch
	if r.err != nil {
		return "", fmt.Errorf("name the build's root directory: %w", r.err)
	}
	return r.name, nil
}

// threadEffectiveCaps is the calling thread's effective capability set; a
// variable so a test can stand in for a host without CAP_SYS_CHROOT.
var threadEffectiveCaps = func() (uint64, error) {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return 0, err
	}
	return uint64(data[1].Effective)<<32 | uint64(data[0].Effective), nil
}

// missingRestoreCaps names the capabilities restoreThreadFS needs that eff
// lacks: setns(CLONE_NEWNS) needs both, and chroot(".") needs CAP_SYS_CHROOT.
func missingRestoreCaps(eff uint64) []string {
	var missing []string
	if eff&filecap.Mask(filecap.CapSysAdmin) == 0 {
		missing = append(missing, "CAP_SYS_ADMIN")
	}
	if eff&filecap.Mask(filecap.CapSysChroot) == 0 {
		missing = append(missing, "CAP_SYS_CHROOT")
	}
	return missing
}
