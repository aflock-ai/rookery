// jade:ring local
// Copyright 2026 The Witness Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package commandrun

import (
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/fanotify"
)

// fakeArming swaps every kernel-touching seam of maybeStartFanotify for a
// recorder. Nothing here unshares, probes or marks.
type fakeArming struct {
	nsErr      error
	newErr     error
	leaves     int
	probed     bool
	newMounts  []string
	newCalled  bool
	nsMounts   []string
	probeError error
	leaveErr   error
}

func (f *fakeArming) install(t *testing.T) {
	t.Helper()
	prevNS, prevP, prevN := enterMountNS, fanotifyProbe, fanotifyNew
	t.Cleanup(func() { enterMountNS, fanotifyProbe, fanotifyNew = prevNS, prevP, prevN })
	enterMountNS = func() ([]string, func() error, error) {
		if f.nsErr != nil {
			return nil, nil, f.nsErr
		}
		return f.nsMounts, func() error { f.leaves++; return f.leaveErr }, nil
	}
	fanotifyProbe = func(string) error { f.probed = true; return f.probeError }
	fanotifyNew = func(_ string, mounts ...string) (*fanotify.Handler, error) {
		f.newCalled, f.newMounts = true, mounts
		return nil, f.newErr
	}
}

// Without a private mount namespace the only marks left are host-wide ones,
// which is the freeze. So no namespace means no fanotify: auto mode reports
// the gap, strict mode refuses, and nothing is probed or marked.
func TestFanotifyWithoutPrivateMountNamespaceNeverArms(t *testing.T) {
	f := &fakeArming{nsErr: errors.New("unshare: operation not permitted")}
	f.install(t)

	t.Setenv(EnvVarFanotify, "auto")
	s, out, err := maybeStartFanotify(t.TempDir(), nil, "", "")
	if err != nil || s != nil || out.State != fanotifyUnavailable {
		t.Fatalf("auto = %v, %+v, %v; want unavailable, no session", s, out, err)
	}
	t.Setenv(EnvVarFanotify, "on")
	if _, _, err := maybeStartFanotify(t.TempDir(), nil, "", ""); err == nil {
		t.Fatal("required fanotify without a private mount namespace must fail")
	}
	if f.probed || f.newCalled {
		t.Fatalf("probed=%v new=%v; nothing may be marked outside the build namespace", f.probed, f.newCalled)
	}
}

// The marks go on the mounts of the build's namespace, and a failure after
// entering it leaves it, so the thread is not returned to the pool inside it.
func TestFanotifyMarksTheBuildNamespaceMountsAndLeavesOnFailure(t *testing.T) {
	f := &fakeArming{nsMounts: []string{"/", "/home"}, newErr: errors.New("FanotifyInit: EPERM")}
	f.install(t)
	t.Setenv(EnvVarFanotify, "auto")

	_, out, err := maybeStartFanotify(t.TempDir(), nil, "", "")
	if err != nil || out.State != fanotifyUnavailable {
		t.Fatalf("= %+v, %v; want unavailable", out, err)
	}
	if !reflect.DeepEqual(f.newMounts, []string{"/", "/home"}) {
		t.Fatalf("New got mounts %q, want the namespace's", f.newMounts)
	}
	if f.leaves != 1 {
		t.Fatalf("left the namespace %d times, want 1", f.leaves)
	}

	f.newCalled, f.leaves, f.probeError = false, 0, errors.New("no mark")
	_, _, _ = maybeStartFanotify(t.TempDir(), nil, "", "")
	if f.newCalled || f.leaves != 1 {
		t.Fatalf("after a failed probe: new=%v leaves=%d; want no New and one leave", f.newCalled, f.leaves)
	}
}

// A read through a mount fanotify did not mark (one the build mounted, or one
// that propagated in after the namespace was copied) yields no fanotify
// digest. The eBPF record of that open must survive the merge as a gap; it
// is never silently dropped.
func TestReadThroughUnmarkedMountStaysAGap(t *testing.T) {
	procs := []ProcessInfo{{
		ProcessID: 7,
		UnhashedOpens: []UnhashedOpen{
			{Path: "/mnt/private/crtendS.o", Reason: "fanotify-authoritative: eBPF openat content hash skipped (no captured fd)"},
			{Path: "/usr/lib/libc.so.6"},
		},
	}}
	fan := map[string][32]byte{"/usr/lib/libc.so.6": {1}}

	mergeFanotifyDigests(procs, fan, nil)

	if got := procs[0].UnhashedOpens; len(got) != 1 || got[0].Path != "/mnt/private/crtendS.o" {
		t.Fatalf("UnhashedOpens after merge = %+v; the unmarked read must stay a gap", got)
	}
	if _, ok := procs[0].OpenedFiles["/usr/lib/libc.so.6"]; !ok {
		t.Fatal("the marked read must be promoted with fanotify's digest")
	}
}

// setns resets the thread's root as well as its cwd. Under a chroot, a thread
// that only restored its cwd would read absolute paths outside cilock's root,
// so the root is restored (fchdir to it, chroot "."), then the cwd, in order.
func TestRestoreThreadFSRestoresRootThenCwd(t *testing.T) {
	var calls []string
	ops := threadFSOps{
		setns:  func(fd int) error { calls = append(calls, fmt.Sprintf("setns %d", fd)); return nil },
		fchdir: func(fd int) error { calls = append(calls, fmt.Sprintf("fchdir %d", fd)); return nil },
		chroot: func(p string) error { calls = append(calls, "chroot "+p); return nil },
	}
	if err := restoreThreadFS(ops, 10, 11, 12); err != nil {
		t.Fatal(err)
	}
	want := []string{"setns 10", "fchdir 11", "chroot .", "fchdir 12"}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("calls = %q, want %q", calls, want)
	}
}

// Every step's failure surfaces; none is swallowed into a half-restored thread.
func TestRestoreThreadFSReportsEachFailure(t *testing.T) {
	for step := 0; step < 4; step++ {
		n := 0
		fail := func() error {
			n++
			if n-1 == step {
				return errors.New("EPERM")
			}
			return nil
		}
		ops := threadFSOps{
			setns:  func(int) error { return fail() },
			fchdir: func(int) error { return fail() },
			chroot: func(string) error { return fail() },
		}
		if err := restoreThreadFS(ops, 1, 2, 3); err == nil {
			t.Fatalf("failure at step %d was not reported", step)
		}
	}
}

// A thread that could not be restored is a hard error even in auto mode:
// degrading to "unavailable" would carry on reading files through it.
func TestFanotifyLeaveFailureIsFatal(t *testing.T) {
	f := &fakeArming{nsMounts: []string{"/"}, newErr: errors.New("no fanotify"), leaveErr: errors.New("setns: EPERM")}
	f.install(t)
	t.Setenv(EnvVarFanotify, "auto")
	if _, _, err := maybeStartFanotify(t.TempDir(), nil, "", ""); err == nil {
		t.Fatal("a failed namespace restore must fail the run")
	}
}

// A namespace setup step that fails, and whose cleanup also fails, leaves the
// thread unrestored. That must stop the run in auto mode too, not degrade to
// "fanotify unavailable"; a plain setup failure still degrades.
func TestFanotifySetupFailureWithFailedRestoreIsFatal(t *testing.T) {
	for _, tc := range []struct {
		name  string
		err   error
		fatal bool
	}{
		{"setup and restore failed", errors.Join(errors.New("read build mountinfo: EIO"),
			fmt.Errorf("%w: re-enter mount namespace: EPERM", errThreadNotRestored)), true},
		{"setup failed, restore fine", errors.New("unshare mount namespace: EPERM"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeArming{nsErr: tc.err}
			f.install(t)
			t.Setenv(EnvVarFanotify, "auto")
			s, out, err := maybeStartFanotify(t.TempDir(), nil, "", "")
			if tc.fatal {
				if err == nil || !errors.Is(err, errThreadNotRestored) {
					t.Fatalf("err = %v, outcome %+v; want a fatal restore error", err, out)
				}
				return
			}
			if err != nil || s != nil || out.State != fanotifyUnavailable {
				t.Fatalf("= %v, %+v, %v; want unavailable", s, out, err)
			}
		})
	}
}

// Every restore step's failure carries errThreadNotRestored, so callers can
// tell it from an availability failure.
func TestRestoreThreadFSFailuresAreMarked(t *testing.T) {
	ops := threadFSOps{
		setns:  func(int) error { return nil },
		fchdir: func(int) error { return nil },
		chroot: func(string) error { return errors.New("EPERM") },
	}
	if err := restoreThreadFS(ops, 1, 2, 3); !errors.Is(err, errThreadNotRestored) {
		t.Fatalf("err = %v; want errThreadNotRestored", err)
	}
}
