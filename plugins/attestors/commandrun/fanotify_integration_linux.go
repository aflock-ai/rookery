// Copyright 2026 The Witness Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package commandrun

import (
	"context"
	"crypto"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/fanotify"
)

// EnvVarFanotify selects the fanotify integrity gate. Values:
//   - "" (unset): DEFAULT — same as "auto" (enable if available).
//     fanotify is the authoritative, synchronous content-hash source
//     that closes the eBPF write-tap gap on kernels where the CO-RE
//     object (or its host-rebuilt variant) mis-hashes writes — e.g.
//     GitHub's Azure 6.17 runner, where the eBPF tap silently dropped
//     every product digest and shipped an empty product tree. Defaulting
//     it ON means correct product capture out of the box.
//   - "auto": enable if Probe succeeds; otherwise continue without it and
//     report the reason (fanotifyOutcome), which runCmd prints and records
//     as a summary.coverage gap. Never silent.
//   - "1" / "on": REQUIRE fanotify; error if Probe fails
//   - "0" / "off" / "off-explicit": explicitly disable (BPF-only)
const EnvVarFanotify = "CILOCK_FANOTIFY"

// fanotifySession bundles the running Handler and its goroutine so
// the trace path can stop + harvest digests cleanly at end-of-trace.
type fanotifySession struct {
	h      *fanotify.Handler
	cancel context.CancelFunc
	wg     sync.WaitGroup
	// leaveNS moves the arming thread out of the build's mount namespace.
	leaveNS func() error
}

// leaveMountNS is called on runCmd's goroutine once the build is forked (it
// has inherited the namespace) or the run is abandoned. Idempotent and
// nil-safe. An error means this thread's namespace, root or working directory
// could not be restored, so cilock must not go on reading files from it.
func (s *fanotifySession) leaveMountNS() error {
	if s != nil && s.leaveNS != nil {
		return s.leaveNS()
	}
	return nil
}

// setBuildPgid scopes the handler's blocking hash to the build's own process
// group, so foreign openers (the CI runner that launched cilock, sibling
// containers sharing this superblock) are released immediately instead of
// being stalled on a hash — a stall can make the runner miss our step shell's
// exit and hang to the job timeout. pid is the wrapped build's pid; with
// Setpgid (configureProcessReaping) the child is a group leader, so its pgid
// equals its pid. No-op on a nil session. Call once, right after the build
// starts.
func (s *fanotifySession) setBuildPgid(pid int) {
	if s == nil || s.h == nil {
		return
	}
	s.h.SetBuildPgid(pid)
}

// handlerStartTimeout bounds the wait for the fanotify handler to start polling.
const handlerStartTimeout = time.Second

// fanotifyProbe and fanotifyNew are the capability probe and constructor
// maybeStartFanotify uses; variables so tests can force "unavailable" on a
// host that has CAP_SYS_ADMIN.
var (
	fanotifyProbe = fanotify.Probe
	fanotifyNew   = fanotify.New
)

// maybeStartFanotify decides whether to enable the fanotify integrity
// gate, probes capability, and starts the handler goroutine. Returns
// the session and an outcome saying whether it is active, disabled, or
// unavailable (with the reason), or an error when fanotify was explicitly
// REQUIRED ("1"/"on", i.e. --hardening strict) but unavailable.
//
// The probe + activate sequence costs a few syscalls and is safe to
// call regardless of trace mode; we just gate on the env var.
func maybeStartFanotify(workingDir string, skipHash func(string) bool, buildTempDir, buildHome string) (*fanotifySession, fanotifyOutcome, error) {
	mode := os.Getenv(EnvVarFanotify)
	switch mode {
	case "0", "off", "off-explicit":
		// Explicit opt-out — operator chose BPF-only.
		return nil, fanotifyOutcome{State: fanotifyDisabled, Reason: EnvVarFanotify + "=" + mode}, nil
	case "", "auto", "1", "on":
		// Unset now defaults to auto (enable-if-available). "1"/"on"
		// additionally REQUIRE it (see `required` below).
		// continue
	default:
		// Unknown value — treat as disabled but log so operators can
		// notice typos.
		log.Debugf("(fanotify) unknown %s=%q; disabled", EnvVarFanotify, mode)
		return nil, fanotifyOutcome{State: fanotifyDisabled, Reason: fmt.Sprintf("unrecognised %s=%q", EnvVarFanotify, mode)}, nil
	}

	if workingDir == "" {
		workingDir = "."
	}
	required := mode == "1" || mode == "on"

	// The marks go on the mounts of a namespace only the build will run in.
	// Without one the only marks left are host-wide, which is the freeze, so
	// fanotify is unavailable rather than armed host-wide.
	mounts, leave, err := enterMountNS()
	if err != nil {
		// A setup failure whose cleanup also failed leaves this thread in
		// the build namespace or under its root: stop, in every mode.
		if errors.Is(err, errThreadNotRestored) {
			return nil, fanotifyOutcome{}, err
		}
		if required {
			return nil, fanotifyOutcome{}, &fanotifyUnavailableError{cause: err}
		}
		log.Debugf("(fanotify) no private mount namespace (auto-mode, continuing without it): %v", err)
		return nil, fanotifyOutcome{State: fanotifyUnavailable, Reason: err.Error()}, nil
	}

	if err := fanotifyProbe(workingDir); err != nil {
		if lerr := leave(); lerr != nil {
			return nil, fanotifyOutcome{}, fmt.Errorf("leaving the build mount namespace: %w", lerr)
		}
		if required {
			return nil, fanotifyOutcome{}, &fanotifyUnavailableError{cause: err}
		}
		log.Debugf("(fanotify) probe failed (auto-mode, continuing without it): %v", err)
		return nil, fanotifyOutcome{State: fanotifyUnavailable, Reason: err.Error()}, nil
	}

	h, err := fanotifyNew(workingDir, mounts...)
	if err != nil {
		if lerr := leave(); lerr != nil {
			return nil, fanotifyOutcome{}, fmt.Errorf("leaving the build mount namespace: %w", lerr)
		}
		if required {
			return nil, fanotifyOutcome{}, &fanotifyUnavailableError{cause: err}
		}
		log.Debugf("(fanotify) New failed (auto-mode, continuing without it): %v", err)
		return nil, fanotifyOutcome{State: fanotifyUnavailable, Reason: err.Error()}, nil
	}
	// Skip synchronous hashing of build-internal cache/temp paths — the
	// dominant open volume on cold builds, content-addressed by lockfiles,
	// and not products. Set before Run starts its goroutine (race-free).
	h.SkipHash = skipHash
	// The build's own $TMPDIR is scratch it rewrites files in, so those get
	// no hash-once mark (#15568).
	if buildTempDir != "" {
		h.SetBuildTempDir(buildTempDir, workingDir)
	}
	// Tool state a build rewrites through a shared mapping in place: the Go
	// toolchain's telemetry counters, which every go command maps writable
	// (measured: the only rewrite windows across the six tracebench
	// workloads, 4 on go-build). Not inputs, so they get no mark either.
	if buildHome != "" {
		h.SetBuildTempDir(filepath.Join(buildHome, ".config", "go", "telemetry"), workingDir)
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &fanotifySession{h: h, cancel: cancel, leaveNS: leave}
	s.wg.Add(1)
	ready := make(chan struct{})
	go func() {
		defer s.wg.Done()
		close(ready) // signal we entered the goroutine
		if err := h.Run(ctx); err != nil {
			log.Debugf("(fanotify) Run returned: %v", err)
		}
	}()
	// Wait for the handler goroutine to actually start polling.
	// Without this, the kernel mark IS armed (set in fanotify.New)
	// but events queue in the kernel buffer until userspace polls.
	// Under cold-start burst workloads we'd see the queue overflow
	// before the goroutine drained the first event. A short settling
	// period gives the goroutine its first poll cycle before c.Start()
	// races to fork the tracee.
	<-ready
	// Wait until Run is about to poll (its workers are up). This was a fixed
	// 50 ms sleep on every traced run; the signal takes microseconds. The
	// bound only keeps a Run that never reports from holding the build back.
	select {
	case <-h.Started():
	case <-time.After(handlerStartTimeout):
		log.Debugf("(fanotify) handler did not report it was polling within %v; starting the build anyway", handlerStartTimeout)
	}
	log.Debugf("(fanotify) integrity gate active on %s", workingDir)
	return s, fanotifyOutcome{State: fanotifyActive}, nil
}

// stop drains the handler and harvests its digests. Safe to call on
// nil session (the typical disabled case).
//
// The harvest comes AFTER the handler goroutine and its workers have
// finished (Run drains what the kernel had queued, and its workers finish
// every dispatched event before it returns) and after the fanotify fd is
// closed, because confirming the close-write digests re-reads the files.
// Harvesting first raced the build's final close-writes and could ship an
// earlier close-write digest as the final product (#12244).
//
// closeWriteUnresolved names written files whose event-time digest does not
// match their bytes now; the caller hashes them at attestation time.
func (s *fanotifySession) stop() (openDigests, closeWriteDigests map[string][32]byte, closeWriteUnresolved map[string]bool, stats fanotify.Stats) {
	if s == nil {
		return nil, nil, nil, fanotify.Stats{}
	}
	s.cancel()
	s.wg.Wait()
	_ = s.h.Close()
	openDigests = s.h.Digests()
	closeWriteDigests, closeWriteUnresolved = s.h.FinalCloseWriteDigests()
	stats = s.h.GetStats()
	return openDigests, closeWriteDigests, closeWriteUnresolved, stats
}

// mergeFanotifyDigests folds fanotify-captured (path → SHA-256) into
// every process's OpenedFiles map. Fanotify digests are authoritative
// (kernel-synchronous, race-free) so they OVERWRITE any prior digest
// for the same path. Returns:
//   - touched: count of OpenedFiles entries upgraded
//   - fanotifyOnly: paths fanotify hashed that NO process recorded
//     an open for. These represent BPF-missed opens (dropped event,
//     fast-exiting process, watched-set miss) but the kernel-rooted
//     digest is still authoritative. The caller surfaces these as
//     Summary.FanotifyOnlyDigests so no observed open is silently lost.
//
// The model: fanotify digests are GLOBAL (whole-mount), not per-pid;
// but ProcessInfo.OpenedFiles is per-pid. We fold the same fanotify
// digest into every process that recorded an open for the path,
// providing per-pid attribution alongside the kernel-rooted digest.
// writeOpenClaimed (3rd return) is the set of paths whose OpenedFiles entry
// was a WRITE-open (recorded nil-digest to mark "opened to write, not read")
// that fanotify also hashed at open. fanotify hashes every open
// indiscriminately, so that digest is NOT read-evidence — and for an O_CREAT
// output it's the empty pre-write content (#14942) — so the entry stays nil:
// unobserved, never the pre-write bytes. TraceOutputs must exclude
// these from readPaths, otherwise a written product fanotify happened to hash
// gets counted as a read and dropped as an "intermediate" (empty product tree
// on GitHub's Azure runner when fanotify is on and the write-tap fails).
func mergeFanotifyDigests(processes []ProcessInfo, fanDigests map[string][32]byte) (touched int, fanotifyOnly map[string]string, writeOpenClaimed map[string]bool) {
	if len(fanDigests) == 0 {
		return 0, nil, nil
	}
	// Pre-convert to cryptoutil.DigestSet once per path.
	dsCache := make(map[string]cryptoutil.DigestSet, len(fanDigests))
	hexCache := make(map[string]string, len(fanDigests))
	for path, raw := range fanDigests {
		h := hex.EncodeToString(raw[:])
		ds := cryptoutil.DigestSet{
			cryptoutil.DigestValue{Hash: crypto.SHA256}: h,
		}
		dsCache[path] = ds
		hexCache[path] = h
	}
	// Track which paths were claimed by at least one process.
	claimed := make(map[string]bool, len(fanDigests))
	// A nil OpenedFiles entry is a write-open (recorded for inventory, not a
	// read). fanotify's open-time hash of a path ANY process opened to write
	// may be the empty pre-write file, so it upgrades no process's entry for
	// that path: collect them before the per-process pass, or a reader walked
	// before the writer takes the hash (#14942). Each is flagged so
	// TraceOutputs does not demote the written product to an intermediate.
	for i := range processes {
		for path, existing := range processes[i].OpenedFiles {
			if _, ok := dsCache[path]; ok && existing == nil {
				if writeOpenClaimed == nil {
					writeOpenClaimed = make(map[string]bool)
				}
				writeOpenClaimed[path] = true
				claimed[path] = true
			}
		}
	}
	for i := range processes {
		// (1) Upgrade existing OpenedFiles entries to the fanotify
		//     digest — fanotify is kernel-synchronous, race-free, so
		//     it overwrites any BPF-time digest for the same path.
		if processes[i].OpenedFiles != nil {
			for path := range processes[i].OpenedFiles {
				if ds, ok := dsCache[path]; ok {
					claimed[path] = true
					if writeOpenClaimed[path] {
						continue // the write-open's entry stays nil, a reader's keeps its own digest
					}
					processes[i].OpenedFiles[path] = ds
					touched++
				}
			}
		}
		// (2) Reconcile UnhashedOpens against fanotify. Any entry
		//     whose path fanotify successfully hashed is no longer
		//     "unhashed" — promote it back to OpenedFiles with the
		//     fanotify digest and drop the UnhashedOpens entry.
		//     Without this, --require-zero-drops fails on files
		//     that fanotify already rescued (smoke run 26421280285).
		if len(processes[i].UnhashedOpens) > 0 {
			kept := processes[i].UnhashedOpens[:0]
			for _, u := range processes[i].UnhashedOpens {
				if ds, ok := dsCache[u.Path]; ok && !writeOpenClaimed[u.Path] {
					if processes[i].OpenedFiles == nil {
						processes[i].OpenedFiles = make(map[string]cryptoutil.DigestSet)
					}
					processes[i].OpenedFiles[u.Path] = ds
					claimed[u.Path] = true
					touched++
					continue
				}
				kept = append(kept, u)
			}
			processes[i].UnhashedOpens = kept
		}
	}
	// Anything fanotify saw that no process claimed → fanotify-only.
	for path, h := range hexCache {
		if !claimed[path] {
			if fanotifyOnly == nil {
				fanotifyOnly = make(map[string]string)
			}
			fanotifyOnly[path] = h
		}
	}
	return touched, fanotifyOnly, writeOpenClaimed
}

type fanotifyUnavailableError struct {
	cause error
}

func (e *fanotifyUnavailableError) Error() string {
	return "fanotify required but unavailable: " + e.cause.Error()
}

func (e *fanotifyUnavailableError) Unwrap() error { return e.cause }
