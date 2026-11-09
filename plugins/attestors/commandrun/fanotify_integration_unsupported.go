// Copyright 2026 The Witness Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build !linux

package commandrun

import (
	"os/exec"
	"time"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/fanotify"
)

// EnvVarFanotify is exported for cross-platform reference; on non-Linux
// it's never consulted.
const EnvVarFanotify = "CILOCK_FANOTIFY"

type fanotifySession struct {
	exited     exitedCloserResult
	closeWatch closeRecorder
	order      *fanotifyOrder
}

// closeRecorder is the eBPF close record, which exists only on Linux.
type closeRecorder interface{ Close() }

type exitedCloserResult struct {
	attributed, foreign uint64
	unread, unrecorded  uint64
	foreignPaths        []string
	foreignPids         []int
	off                 string
}

// maybeStartFanotify: fanotify is Linux-only. The outcome is "disabled" so a
// caller that asks is never told it ran; coverage ignores it for non-Linux
// backends.
func maybeStartFanotify(workingDir string, skipHash func(string) bool, buildTempDir, buildHome string) (*fanotifySession, fanotifyOutcome, error) {
	return nil, fanotifyOutcome{State: fanotifyDisabled, Reason: "fanotify is Linux-only"}, nil
}

// fanotifyStatsStub mirrors fanotify.Stats fields the Linux integration
// reads; on non-Linux all values are zero.
type fanotifyStatsStub struct {
	EventsHashed     uint64
	HandlerTimeouts  uint64
	QueueOverflows   uint64
	DigestsCapHit    uint64
	CacheSkips       uint64
	IgnoreMarksAdded uint64
	IgnoreMarkErrors uint64

	IgnoreMarksRemoved       uint64
	IgnoreMarkRemoveErrors   uint64
	UnobservedRewriteWindows uint64
	SharedWritesWhileIgnored uint64
	ReaderFailures           uint64
	KernelDenials            uint64
	InflightStalls           uint64
	PreStartEvents           uint64
	PreStartUndecided        uint64
	PreStartBuild            uint64
	PreStartWindowNanos      uint64
	CloseWritesNoFd          uint64
	PgidLeaderUnbound        uint64
	LineageAdmitted          uint64
	LineageRejected          uint64
	LineageDisputed          uint64
	LineageUndecided         uint64
	PermWait                 fanotify.PermWait
}

func (s *fanotifySession) stop() (map[string][32]byte, map[string][32]byte, map[string]bool, fanotifyStatsStub) {
	return nil, nil, nil, fanotifyStatsStub{}
}

// leaveMountNS is a no-op on non-Linux (no fanotify session exists).
func (s *fanotifySession) leaveMountNS() error { return nil }

func (s *fanotifySession) runStarted() time.Time { return time.Now() }

func (s *fanotifySession) runEnded() time.Time { return time.Now() }

// setBuildPgid is a no-op on non-Linux (no fanotify session exists).
func (s *fanotifySession) setBuildPgid(pid int) {}

func (s *fanotifySession) setBuildLineage(consumer any) {}

func (s *fanotifySession) setBuildCredential(c *exec.Cmd) {}

// fanotifyOrder exists only on Linux.
type fanotifyOrder struct{}

func (o *fanotifyOrder) multiFilePaths() map[string]bool { return nil }

func (o *fanotifyOrder) reusedInodePaths() map[string]bool { return nil }

func (o *fanotifyOrder) identityTrackingOverflowed() bool { return false }

func (o *fanotifyOrder) reusedInodeNumbers() map[[2]uint64]bool { return nil }

func (o *fanotifyOrder) boundDigests() map[uint32][32]byte { return nil }

func mergeFanotifyDigests(processes []ProcessInfo, fanDigests map[string][32]byte, order *fanotifyOrder) (int, map[string]string, map[string]bool) {
	return 0, nil, nil
}
