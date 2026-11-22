// jade:ring local
// Copyright 2026 The Witness Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package commandrun

import (
	"errors"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/filecap"
)

// Leaving the build's mount namespace is setns(CLONE_NEWNS), which the kernel
// allows only with CAP_SYS_ADMIN and CAP_SYS_CHROOT. unshare needs only
// CAP_SYS_ADMIN, so a host with the one and not the other arms fanotify and
// then cannot undo it, which stops the run (#18310). The probe must refuse
// before the unshare, as the other setup failures do.

func withThreadCaps(t *testing.T, eff uint64, err error) {
	t.Helper()
	prev := threadEffectiveCaps
	t.Cleanup(func() { threadEffectiveCaps = prev })
	threadEffectiveCaps = func() (uint64, error) { return eff, err }
}

func TestMissingRestoreCapsNamesWhatIsAbsent(t *testing.T) {
	admin, chroot := filecap.Mask(filecap.CapSysAdmin), filecap.Mask(filecap.CapSysChroot)
	for _, tc := range []struct {
		name string
		eff  uint64
		want []string
	}{
		{"both held", admin | chroot, nil},
		{"admin only", admin, []string{"CAP_SYS_CHROOT"}},
		{"chroot only", chroot, []string{"CAP_SYS_ADMIN"}},
		{"neither", 0, []string{"CAP_SYS_ADMIN", "CAP_SYS_CHROOT"}},
		{"unrelated caps do not count", filecap.Mask(filecap.CapBPF, filecap.CapPerfmon), []string{"CAP_SYS_ADMIN", "CAP_SYS_CHROOT"}},
	} {
		got := missingRestoreCaps(tc.eff)
		if strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Errorf("%s: missingRestoreCaps = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestEnterBuildMountNSRefusesBeforeUnsharingWithoutChroot(t *testing.T) {
	withThreadCaps(t, filecap.Mask(filecap.CapBPF, filecap.CapPerfmon, filecap.CapSysAdmin), nil)
	mounts, leave, err := enterBuildMountNS()
	if err == nil {
		_ = leave()
		t.Fatal("entered a mount namespace it cannot leave")
	}
	if mounts != nil || leave != nil {
		t.Fatalf("refusal returned mounts=%v leave!=nil:%v", mounts, leave != nil)
	}
	if errors.Is(err, errThreadNotRestored) {
		t.Fatalf("a probe refusal is not a stuck thread: %v", err)
	}
	if !strings.Contains(err.Error(), "CAP_SYS_CHROOT") {
		t.Fatalf("error must name the missing capability: %v", err)
	}
}

// A capability set that cannot be read is not permission to arm.
func TestEnterBuildMountNSRefusesWhenCapsUnreadable(t *testing.T) {
	probeErr := errors.New("capget: EPERM")
	withThreadCaps(t, 0, probeErr)
	_, leave, err := enterBuildMountNS()
	if err == nil {
		_ = leave()
		t.Fatal("entered a mount namespace with unreadable capabilities")
	}
	if !errors.Is(err, probeErr) {
		t.Fatalf("the refusal must come from the capability probe, got: %v", err)
	}
	if errors.Is(err, errThreadNotRestored) {
		t.Fatalf("unreadable caps is not a stuck thread: %v", err)
	}
}

// End to end through the real namespace step: auto mode records the gap with
// the reason, strict mode refuses with the same words, and neither stops the
// run as errThreadNotRestored does.
func TestFanotifyWithoutChrootCapIsAGapInAutoAndRefusalInStrict(t *testing.T) {
	withThreadCaps(t, filecap.Mask(filecap.CapSysAdmin), nil)
	// TestMain replaces enterMountNS on a shared host (#11877); put the real
	// step back so the capability probe is what answers.
	prevNS := enterMountNS
	t.Cleanup(func() { enterMountNS = prevNS })
	enterMountNS = enterBuildMountNS
	t.Setenv(EnvVarFanotify, "auto")
	s, out, err := maybeStartFanotify(t.TempDir(), "", "")
	if err != nil || s != nil || out.State != fanotifyUnavailable {
		t.Fatalf("auto = %v, %+v, %v; want unavailable and no error", s, out, err)
	}
	if !strings.Contains(out.Reason, "CAP_SYS_CHROOT") {
		t.Fatalf("gap reason must name the capability: %q", out.Reason)
	}

	t.Setenv(EnvVarFanotify, "on")
	_, _, err = maybeStartFanotify(t.TempDir(), "", "")
	if err == nil || !strings.Contains(err.Error(), "CAP_SYS_CHROOT") {
		t.Fatalf("strict = %v; want a refusal naming CAP_SYS_CHROOT", err)
	}
	var ue *fanotifyUnavailableError
	if !errors.As(err, &ue) || errors.Is(err, errThreadNotRestored) {
		t.Fatalf("strict must refuse as unavailable, not as a stuck thread: %v", err)
	}
}
