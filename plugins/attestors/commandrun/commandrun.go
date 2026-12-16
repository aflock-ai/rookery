// Copyright 2021 The Witness Contributors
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

package commandrun

import (
	"bytes"
	"crypto"
	"crypto/sha3"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/detection"
	"github.com/aflock-ai/rookery/attestation/filecap"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/attestation/redact"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/readset"
	"github.com/invopop/jsonschema"
)

const (
	Name = "command-run"
	// Type is the predicate URI the producer emits. v0.2 is the current
	// producer (the interned, _meta-first wire shape — see v2_marshal.go).
	// v0.1 attestations remain *verifiable* via the LegacyDecoder in
	// legacy.go, which registers under a distinct name + the v0.1 URI so
	// `cilock run --attestations command-run` always selects this producer.
	Type    = V02PredicateType
	RunType = attestation.ExecuteRunType

	// EnvVarTraceMode selects the tracing backend. Hoisted to the
	// cross-platform file so commandrun.go can read it for trace-mode
	// detail on non-Linux builds without forcing platform-specific
	// imports.
	//
	//	(unset) | "ebpf" — eBPF (default on Linux). Hard-fail if not available.
	//	"ptrace"        — ptrace+seccomp. Explicit opt-in; no fallback errors.
	EnvVarTraceMode = "CILOCK_TRACE_MODE"
)

// commandWaitDelay bounds how long c.Wait() waits for the exec I/O copy
// goroutines AFTER the wrapped process has already exited. See the large
// comment in runCmd for why this is the anti-hang guarantee. Sized
// generously so a legitimately slow final flush from the real command is
// never clipped; it only ever fires when a lingering descendant is
// holding the inherited stdout/stderr pipe write-end open past process
// exit (in which case the alternative is hanging forever).
//
// A var (not a const) solely so the hang regression test can shorten it
// to keep the suite fast while still exercising the real force-close
// path; production never reassigns it.
var commandWaitDelay = 30 * time.Second

// afterTraceeStart, when set, runs on runCmd's goroutine between c.Start()
// and the trace. It is nil in production. The ptrace thread-affinity test
// uses it to try to move that goroutine off the thread that forked the
// tracee (#10481).
var afterTraceeStart func()

// This is a hacky way to create a compile time error in case the attestor
// doesn't implement the expected interfaces.
var (
	_ attestation.Attestor = &CommandRun{}
	_ CommandRunAttestor   = &CommandRun{}

	_ attestation.TraceInputConflicter = &CommandRun{}
)

type CommandRunAttestor interface {
	// Attestor
	Name() string
	Type() string
	RunType() attestation.RunType
	Attest(ctx *attestation.AttestationContext) error
	Data() *CommandRun
}

// detectorYAML is the attestor's OUTPUT contract (predicate type, run type, the
// trace companion), registered so the catalog's static gate can check it
// against the live interfaces. It carries no detection gate: command-run is
// always on (see always_on in the file).
//
//go:embed detector.yaml
var detectorYAML []byte

func init() {
	attestation.RegisterAttestation(Name, Type, RunType, func() attestation.Attestor {
		return New()
	}, keepArgConfigOption(), traceSplitConfigOption())
	detection.Register(Name, detectorYAML)
}

type Option func(*CommandRun)

func WithCommand(cmd []string) Option {
	return func(cr *CommandRun) {
		cr.Cmd = cmd
	}
}

func WithMaterials(materials map[string]cryptoutil.DigestSet) Option {
	return func(cr *CommandRun) {
		cr.materials = materials
	}
}

// WithReadSetRecorder runs the command under a cache-key recorder (the test
// cache's seccomp-notify backend) instead of a tracer. The recorder's read set
// is not command-run evidence: it is never marshalled, only handed back by
// ReadSet. It cannot be combined with tracing.
func WithReadSetRecorder(rec readset.Recorder) Option {
	return func(cr *CommandRun) {
		cr.readSetRecorder = rec
	}
}

func WithTracing(enabled bool) Option {
	return func(cr *CommandRun) {
		cr.enableTracing = enabled
	}
}

// WithScriptCapture selects how much of an executed script or makefile is
// recorded. Defaults to ScriptCaptureIdentity (path + digest, no bytes).
//
// ScriptCaptureContent embeds the script body and is opt-in per step: scripts
// routinely inline credentials, and an attestation is signed, immutable and
// broadly readable.
func WithScriptCapture(mode ScriptCaptureMode) Option {
	return func(cr *CommandRun) {
		cr.scriptCapture = mode
	}
}

// WithScriptGuard installs a check over the captured scripts. It runs after
// capture and BEFORE the command starts; a non-nil error fails the attestation
// and the command never runs. Use it to refuse embedding a body that holds a
// credential: under ScriptCaptureContent the refs carry the exact bytes that
// would be signed.
func WithScriptGuard(guard func([]ScriptRef) error) Option {
	return func(cr *CommandRun) {
		cr.scriptGuard = guard
	}
}

// WithTraceFileContent opts into workspace content snapshots from macOS file-access reports.
// It requires tracing and does not establish consumed-byte identity.
func WithTraceFileContent(enabled bool) Option {
	return func(cr *CommandRun) { cr.traceFileContent = enabled }
}

func WithSilent(silent bool) Option {
	return func(cr *CommandRun) {
		cr.silent = silent
	}
}

// WithIgnoreExitCode tells the attestor to record the wrapped command's
// exit code in the predicate but NOT return an error for it, so `cilock run`
// exits 0. Use when the wrapped tool exits non-zero on findings (semgrep,
// gosec, hadolint, checkov, trivy --exit-code, prowler v3, govulncheck).
//
// Without this option a non-zero exit is returned as a DetectionError (see
// exitOutcome): the predicate — exit code, stdout, stderr — is still kept in
// the signed collection and downstream attestors still run; only cilock's own
// exit status is non-zero. So the option changes the run's exit status, never
// the evidence. Policy Rego reads the real exit code via `input.exitcode` in
// both modes and can deny on it. Exposed on the CLI as
// --ignore-command-exit-code.
func WithIgnoreExitCode(ignore bool) Option {
	return func(cr *CommandRun) {
		cr.ignoreExitCode = ignore
	}
}

// WithPrewalkSkipDirs adds directory base names to the pre-trace
// workspace walk's skip list. Directories with these basenames are
// not descended into during the snapshot used to distinguish
// overwrites from clean creations. Additive on top of the built-in
// defaults (.git, node_modules, vendor, .cache).
//
// Each entry should be a single directory NAME (basename), not a
// path. Empty entries are silently ignored.
func WithPrewalkSkipDirs(names []string) Option {
	return func(cr *CommandRun) {
		for _, n := range names {
			if n == "" {
				continue
			}
			cr.prewalkSkipDirs = append(cr.prewalkSkipDirs, n)
		}
	}
}

// WithPrewalkIncludeDirs marks directory base names that must NOT
// be skipped during the pre-trace walk, even if those names appear
// in the built-in default skip set or in the operator's
// --prewalk-skip-dir list. Most-specific wins: include beats skip.
//
// Useful when a build legitimately writes into one of the
// default-skipped trees (e.g. a vendoring step that produces files
// under vendor/, or a tool that emits artefacts into .cache/).
func WithPrewalkIncludeDirs(names []string) Option {
	return func(cr *CommandRun) {
		for _, n := range names {
			if n == "" {
				continue
			}
			cr.prewalkIncludeDirs = append(cr.prewalkIncludeDirs, n)
		}
	}
}

// WithRequireZeroDrops enables the fail-closed attestation gate. If
// the trace observed ANY BPF ringbuf drops, fanotify handler
// timeouts, or other data-loss signals at the end of the trace, the
// attestor returns an error instead of emitting a known-incomplete
// attestation. For high-stakes release builds where "we missed some
// events" is unacceptable.
//
// Default off — most builds tolerate the few-percent drop rate on
// JVM-class workloads in exchange for not interrupting CI. Opt in
// via --require-zero-drops or the API.
func WithRequireZeroDrops(require bool) Option {
	return func(cr *CommandRun) {
		cr.requireZeroDrops = require
	}
}

// WithHardeningStrict records that the run asked for --hardening strict,
// which promises no completeness claim the trace cannot prove: the eBPF entry
// probes whose missed count no source reports (before Linux 6.7) are then a
// probe-misses-unmeasured gap rather than only listed.
func WithHardeningStrict(strict bool) Option {
	return func(cr *CommandRun) {
		cr.hardeningStrict = strict
	}
}

// ZeroDropsError signals that --require-zero-drops was set and the
// trace observed loss. Wraps a structured breakdown so the operator
// (and any tooling parsing stderr) can see WHICH counters were
// non-zero.
type ZeroDropsError struct {
	RingbufOpenatDrops     uint64
	RingbufReadTapDrops    uint64
	FanotifyTimeouts       uint64
	FanotifyQueueOverflows uint64
	FanotifyDigestsCapHit  uint64
	// FanotifyIgnoreMarkRemoveErrors and FanotifyCloseWritesNoFd are the
	// rest of the fanotify-events-lost gap (fanotifyEventsLost).
	FanotifyIgnoreMarkRemoveErrors uint64
	FanotifyCloseWritesNoFd        uint64
	PtraceSyscallStopsLost         uint64
	// X32CountUnread is why rank 2's x32 open count could not be read: an
	// unknown count of unrecorded opens (x32CountUnread), not zero.
	X32CountUnread       string
	UnhashedOpensTotal   uint64
	FallbackHashFailures uint64
	FsVeritySealFailures uint64
	ProbeEventsMissed    uint64
	// OpensUnrecorded is the opens-unrecorded gap's count: the files fanotify
	// hashed when the trace recorded no open (#15543), plus the opens the
	// witness saw outside every hooked open syscall.
	OpensUnrecorded uint64
}

func (e *ZeroDropsError) Error() string {
	return fmt.Sprintf(
		"attestation rejected (--require-zero-drops): "+
			"bpf-openat-drops=%d bpf-readtap-drops=%d "+
			"fanotify-timeouts=%d fanotify-queue-overflows=%d fanotify-cap-hit=%d "+
			"fanotify-ignore-mark-remove-errors=%d fanotify-close-writes-no-fd=%d ptrace-syscall-stops-lost=%d "+
			"unhashed-opens=%d fallback-hash-failures=%d fsverity-failures=%d probe-events-missed=%d opens-unrecorded=%d "+
			"x32-count-unread=%q",
		e.RingbufOpenatDrops, e.RingbufReadTapDrops,
		e.FanotifyTimeouts, e.FanotifyQueueOverflows, e.FanotifyDigestsCapHit,
		e.FanotifyIgnoreMarkRemoveErrors, e.FanotifyCloseWritesNoFd, e.PtraceSyscallStopsLost,
		e.UnhashedOpensTotal, e.FallbackHashFailures, e.FsVeritySealFailures, e.ProbeEventsMissed, e.OpensUnrecorded,
		e.X32CountUnread,
	)
}

// zeroDropsGate inspects the trace diagnostics and returns a
// ZeroDropsError when ANY data-loss counter is non-zero. Called
// from runCmd when WithRequireZeroDrops is set.
//
// What counts as a drop:
//   - RingbufOpenatDrops > 0: openat events the BPF kernel side lost
//   - RingbufReadTapDrops > 0: content chunks lost
//   - ProbeEventsMissed > 0: probe hits the kernel skipped, events never emitted
//   - FanotifyTimeouts > 0: handler too slow → kernel default-allow
//   - UnhashedOpensTotal > 0: files we observed opening but couldn't hash
//   - FallbackHashFailures > 0: aggregate hash failures (silent + recorded)
//   - FsVeritySealFailures > 0: kernel sealing returned an error
//
// Note: PartialReadFallbacks is NOT a drop — partial reads are a
// CORRECT behavior (we fall back to the openat-time digest which
// is still authoritative). Don't fail on those.
func (r *CommandRun) zeroDropsGate() error {
	if r.Summary == nil {
		// Trace produced no summary — that's itself a degradation
		// signal, but for now we don't treat it as a drop.
		return nil
	}
	d := r.Summary.Diagnostics
	// "Drop" means LOST data — we can't even surface evidence that an
	// open happened. There are two distinct failure modes:
	//
	//   HARD DROPS (this gate fails on these):
	//     - RingbufOpenatDrops: kernel-side BPF ringbuf overflow.
	//       The open event itself is gone; we don't know it happened.
	//     - RingbufReadTapDrops: same, for content chunks.
	//     - FanotifyTimeouts / QueueOverflows / DigestsCapHit:
	//       fanotify lost the event OR the kernel default-allowed
	//       a syscall we couldn't process in time.
	//     - FsVeritySealFailures: kernel sealing rejected.
	//
	//   SOFT DROPS (recorded, NOT gated):
	//     - UnhashedOpens entries: we observed the open and recorded
	//       its path, syscall, pid, and reason. We just don't have a
	//       content hash. The verifier sees per-file evidence and
	//       decides what to do with it. This is strictly more
	//       transparent than the "vanishing into a counter" prior
	//       behavior — every UnhashedOpen is a documented gap, not
	//       a blind spot.
	//     - FallbackHashFailures: secondary capture-path failures
	//       on files fanotify may or may not have rescued; either
	//       way the attestation has per-file evidence.
	//
	// The model: HARD drops fail the build (blindspot, no recovery).
	// SOFT drops downgrade the per-file digest to "open recorded
	// without content" — surfaceable in attestation, queryable by
	// the verifier. Hosted-GHA workloads with toolchain reads under
	// /opt/hostedtoolcache always have a few of these from
	// startup-race / fast-fork-exec patterns; making them fail-closed
	// turns require-zero-drops into a permanent red light.
	//
	// A trace that recorded no open while fanotify hashed files the build
	// opened lost them all (opensUnrecorded): a hard drop as well, and so is
	// an open the witness saw the kernel complete outside every hooked open
	// syscall (OpenWitnessUnrecorded), the same count the opens-unrecorded
	// gap carries.
	//
	// The fanotify losses are the whole fanotify-events-lost gap
	// (fanotifyEventsLost), and an x32 open count that could not be read is
	// an unknown number of unrecorded opens: the gate refuses what the
	// coverage a verifier recomputes reports lost.
	opensUnrecorded := opensUnrecordedCount(d) + d.OpenWitnessUnrecorded
	x32Unread := x32CountUnread(d)
	if d.RingbufOpenatDrops > 0 || d.RingbufReadTapDrops > 0 || d.PtraceSyscallStopsLost > 0 ||
		fanotifyEventsLost(d) > 0 ||
		d.FsVeritySealFailures > 0 || d.ProbeEventsMissed > 0 || opensUnrecorded > 0 || x32Unread != "" {
		return &ZeroDropsError{
			OpensUnrecorded:                opensUnrecorded,
			RingbufOpenatDrops:             d.RingbufOpenatDrops,
			RingbufReadTapDrops:            d.RingbufReadTapDrops,
			FanotifyTimeouts:               d.FanotifyTimeouts,
			FanotifyQueueOverflows:         d.FanotifyQueueOverflows,
			FanotifyDigestsCapHit:          d.FanotifyDigestsCapHit,
			FanotifyIgnoreMarkRemoveErrors: d.FanotifyIgnoreMarkRemoveErrors,
			FanotifyCloseWritesNoFd:        d.FanotifyCloseWritesNoFd,
			PtraceSyscallStopsLost:         d.PtraceSyscallStopsLost,
			X32CountUnread:                 x32Unread,
			UnhashedOpensTotal:             d.UnhashedOpensTotal,
			FallbackHashFailures:           d.FallbackHashFailures,
			FsVeritySealFailures:           d.FsVeritySealFailures,
			ProbeEventsMissed:              d.ProbeEventsMissed,
		}
	}
	return nil
}

// recordFanotifyDiagnostics copies the fanotify session's counters into d.
func (r *CommandRun) recordFanotifyDiagnostics(d *TraceDiagnostics) {
	// Fanotify integrity-gate stats. FanotifyAvailable is
	// true iff any events were hashed (the handler was active);
	// merged-count tells verifiers how many BPF digests got
	// upgraded to kernel-synchronous fanotify digests.
	if r.fanotifyEventsHashed > 0 || r.fanotifyDigestsMerged > 0 {
		d.FanotifyAvailable = true
		d.FanotifyEventsHashed = r.fanotifyEventsHashed
		d.FanotifyDigestsMerged = r.fanotifyDigestsMerged
		d.FanotifyIgnoreMarksAdded = r.fanotifyIgnoreMarksAdded
		d.FanotifyIgnoreMarksRemoved = r.fanotifyIgnoreMarksRemoved
	}
	// Recorded whether or not anything was hashed: a reader that
	// failed before its first event, or a queue that overflowed and
	// timeouts that took every hash, are exactly the runs that hashed
	// nothing. Gated on a hash, these losses (fanotify-events-lost,
	// fanotify-rewrite-window) went unreported in the worst case.
	d.FanotifyTimeouts = r.fanotifyTimeouts
	d.FanotifyQueueOverflows = r.fanotifyQueueOverflows
	d.FanotifyDigestsCapHit = r.fanotifyDigestsCapHit
	d.FanotifyIgnoreMarkErrors = r.fanotifyIgnoreMarkErrors
	d.FanotifyIgnoreMarkRemoveErrors = r.fanotifyIgnoreMarkRemoveErrors
	d.FanotifyUnobservedRewriteWindows = r.fanotifyUnobservedRewriteWindows
	d.FanotifySharedWritesWhileIgnored = r.fanotifySharedWritesWhileIgnored
	d.FanotifyReaderFailures = r.fanotifyReaderFailures
	d.FanotifyKernelDenials = r.fanotifyKernelDenials
	d.FanotifyPgidLeaderUnbound = r.fanotifyPgidLeaderUnbound
	d.FanotifyLineageAdmitted = r.fanotifyLineage[0]
	d.FanotifyLineageRejected = r.fanotifyLineage[1]
	d.FanotifyLineageDisputed = r.fanotifyLineage[2]
	d.FanotifyLineageUndecided = r.fanotifyLineage[3]
	d.FanotifyInflightStalls = r.fanotifyInflightStalls
	d.FanotifyPreStartEvents = r.fanotifyPreStartEvents
	d.FanotifyPreStartUndecided = r.fanotifyPreStartUndecided
	d.FanotifyPreStartBuild = r.fanotifyPreStartBuild
	d.FanotifyPreStartWindowMicros = r.fanotifyPreStartWindowNanos / 1000
	d.FanotifyCloseWritesNoFd = r.fanotifyCloseWritesNoFd
	d.FanotifyExitedClosesAttributed = r.fanotifyExited.attributed
	d.FanotifyExitedClosesForeign = r.fanotifyExited.foreign
	d.FanotifyExitedClosesUnrecorded = r.fanotifyExited.unrecorded
	d.FanotifyExitedClosesUnread = r.fanotifyExited.unread
	if r.fanotifyExited.attributed+r.fanotifyExited.foreign > 0 {
		d.FanotifyExitedCloserAttributionOff = r.fanotifyExited.off
	}
}

// captureDiagnostics is diagnostics.capture from what the trace stashed, nil
// when nothing was.
func (r *CommandRun) captureDiagnostics() *CaptureDiagnostics {
	if r.openCapture == nil && r.writersCapture == nil && r.admissionCapture == nil && r.procCapture == nil {
		return nil
	}
	return &CaptureDiagnostics{Open: r.openCapture, Writers: r.writersCapture, Admission: r.admissionCapture, Preemption: r.preemption, Proc: r.procCapture}
}

func New(opts ...Option) *CommandRun {
	cr := &CommandRun{traceSplitThreshold: DefaultTraceSplitThreshold, traceSkeletonNext: os.Getenv(TraceSkeletonNextEnv) == "1"}

	for _, opt := range opts {
		opt(cr)
	}

	return cr
}

// SocketInfo records a socket creation syscall.
type SocketInfo struct {
	Family   string `json:"family"`   // AF_INET, AF_INET6, AF_UNIX, etc.
	Type     string `json:"type"`     // SOCK_STREAM, SOCK_DGRAM, etc.
	Protocol int    `json:"protocol"` // 0 = default, 6 = TCP, 17 = UDP
	FD       int    `json:"fd"`       // file descriptor returned
}

// The socket-family vocabulary carried in SocketInfo.Family and
// NetworkConnection.Family. These names are part of the WIRE CONTRACT — they
// travel inside the signed predicate and a verifier reads them — so the whole
// vocabulary lives here beside the structs that carry it rather than inside one
// backend.
const (
	// FamilyIPv4 and FamilyIPv6 are IP sockets whose version the observer read
	// from the kernel.
	FamilyIPv4 = "AF_INET"
	FamilyIPv6 = "AF_INET6"

	// FamilyUnix is a local socket named by filesystem path.
	FamilyUnix = "AF_UNIX"

	// FamilyNetlink is a Linux kernel-configuration socket. It reaches the
	// local kernel and cannot name a remote host.
	FamilyNetlink = "AF_NETLINK"

	// FamilyInetUnspecified means "an IP socket, but the observer could not
	// tell IPv4 from IPv6". It is NOT a guess at AF_INET: it classifies as IP
	// networking, so an un-versioned observation still breaks hermeticity.
	FamilyInetUnspecified = "AF_INET_UNSPECIFIED"

	// FamilyUnspecified is a sockaddr the observer READ and whose sa_family
	// was AF_UNSPEC. On connect() that is the DISCONNECT idiom: it dissolves a
	// connected UDP socket's association, and glibc's resolver issues one on
	// every hostname lookup. The operation is fully described and what it
	// describes reaches nothing, so it is non-remote.
	//
	// It carries no claim about operations the observer could NOT describe.
	// That is FamilyNotObservable, which is a different fact with a different
	// class, because "this reached nothing" and "I could not see what this
	// reached" must never collapse into one value.
	FamilyUnspecified = "AF_UNSPEC"

	// FamilyVSock is a VM socket. It is REMOTE-CAPABLE and it is NOT IP: a
	// guest reaches its hypervisor host through one, and the host reaches the
	// guest, so a build can pull an undeclared input over AF_VSOCK exactly as
	// it can over TCP. Naming it here is what stops it arriving at a consumer
	// as the Linux tracer's numeric "AF_40" fallback, which no table
	// classifies and which cilock's egress filter therefore dropped — signing
	// a hermetic claim over a build that talked to its host.
	FamilyVSock = "AF_VSOCK"

	// FamilyPacket is a link-layer socket. It is REMOTE-CAPABLE and NOT IP:
	// it writes frames straight onto an interface, so it reaches any host on
	// that segment without an IP-layer destination a tracer could read.
	// Unnamed it arrived as "AF_17" and was counted only by the unclassified
	// default; named, it is counted for what it is (#14821).
	FamilyPacket = "AF_PACKET"
)

// Values a tracer records when it observed a network operation but the
// observation channel did not name part of it.
//
// The distinction they preserve is the one this attestor exists to keep: an
// endpoint we could not name is NOT an endpoint that was not there. A backend
// that dropped such a connection would hand cilock an empty egress list, and
// `Hermetic = len(NetworkEgress) == 0` would turn "we did not look" into "there
// was none" — the exact projection of absence as an authoritative value that
// SLSA L3's hermeticity claim must never rest on.
const (
	// HostNotObservable is the Address of an endpoint whose PORT was observed
	// and whose HOST the platform cannot report. The parentheses are the
	// point: they are legal in neither a DNS name nor an IP literal, so this
	// value cannot be misread as a resolved host, cannot parse as a loopback
	// address, and cannot be dialled. An operator reading
	// "(host-not-observable):443" learns both facts at once — something was
	// fetched over 443, and this platform cannot say from where.
	HostNotObservable = "(host-not-observable)"

	// FDNotObservable is the FD of a connection observed through a channel
	// that does not report file descriptors. Zero would be a real fd (stdin),
	// so an out-of-range value is used to mean "unknown" instead.
	FDNotObservable = -1

	// FamilyNotObservable is the Family of an outbound operation the observer
	// SAW and could not describe: the sockaddr could not be read, or the
	// channel reported the syscall without its arguments. It is a synthetic
	// name, not a kernel domain, and it is deliberately distinct from
	// FamilyUnspecified — AF_UNSPEC is a family that WAS read and reaches
	// nothing, this is a family that was never read at all.
	//
	// It classifies as FamilyClassUnobservable, which a consumer counts as
	// egress. That is the conservative reading and the only honest one: a
	// channel nobody could look at cannot be certified as one that reached
	// nothing, and `Hermetic = len(NetworkEgress) == 0` would otherwise turn
	// "we did not look" into "there was none".
	FamilyNotObservable = "AF_UNOBSERVED"
)

// UnobservedConnection describes an outbound operation a backend SAW and could
// not read the arguments of, so the operation lands in the predicate instead of
// vanishing from it.
//
// Dropping such an event is the fail-open this vocabulary exists to prevent:
// the syscall happened, the attestor is the only witness, and an empty
// Connections list is what `Hermetic = len(NetworkEgress) == 0` reads as proof
// that nothing was reached. Recorded through here it reaches a consumer as
// egress that nobody can name, which is a verdict a policy can waive with its
// eyes open.
func UnobservedConnection(syscall string, fd int) NetworkConnection {
	return NetworkConnection{
		Syscall:   syscall,
		Family:    FamilyNotObservable,
		Address:   HostNotObservable,
		FD:        fd,
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
	}
}

// SocketFamilyClass is what a Family value denotes to a consumer deciding
// whether a connection is a channel through which a build can pull undeclared
// inputs.
type SocketFamilyClass int

const (
	// FamilyClassUndefined is the class of a Family value this vocabulary does
	// not define: the numeric "AF_<n>" a Linux tracer writes for a domain it
	// has no name for, or an empty string from an observer that recorded no
	// family at all.
	//
	// It means "I do not know what this reaches", and the ONLY safe reading of
	// that is that it MIGHT reach a remote host — so a consumer must count it
	// as egress, never drop it. AF_VSOCK is why: it is remote-capable, and
	// before this vocabulary named it, it arrived here as "AF_40", fell into
	// this class, and cilock's filter dropped it. `Hermetic =
	// len(NetworkEgress) == 0` then signed "reached nothing" over a build that
	// reached its hypervisor host.
	//
	// It is the zero value on purpose: a family the vocabulary has not learned
	// yet lands in the conservative class rather than in a permissive one.
	// TestUnclassifiedRuntimeFamilyBreaksHermeticity in cilock pins the
	// consumer half.
	FamilyClassUndefined SocketFamilyClass = iota

	// FamilyClassIP is IP networking: the family through which a build reaches
	// a remote host, and the class that breaks hermeticity. It includes
	// FamilyInetUnspecified, because an IP socket whose version the observer
	// could not read is an OBSERVATION of IP egress, not the absence of one.
	FamilyClassIP

	// FamilyClassUnix is a local socket named by filesystem path, judged by
	// the path rather than by the family.
	FamilyClassUnix

	// FamilyClassNonRemote is a family in this vocabulary that cannot name a
	// remote host, so it is never egress.
	FamilyClassNonRemote

	// FamilyClassRemoteNonIP is a family that reaches a host OUTSIDE this
	// kernel without being IP — AF_VSOCK's guest<->host channel. It is egress:
	// a build can pull an undeclared input through it. It is a separate class
	// from FamilyClassIP rather than a member of it because the Family names
	// travel in the signed predicate, and calling a VM socket "IP" on the wire
	// would be false.
	FamilyClassRemoteNonIP

	// FamilyClassUnobservable is an outbound operation the observer SAW and
	// could not describe — FamilyNotObservable. A consumer counts it as
	// egress.
	//
	// It is separate from FamilyClassNonRemote because those two answer
	// different questions. Non-remote answers "what does this channel reach?"
	// with "nothing outside this kernel". Unobservable answers it with "I
	// cannot say", and the only safe reading of "I cannot say" is that it
	// might have reached anything. Collapsing the second into the first is how
	// a build that fetched over a channel nobody could see gets signed
	// hermetic.
	//
	// It is also separate from FamilyClassUndefined, which is about the
	// VOCABULARY not defining a string. This one is a defined member of the
	// vocabulary whose meaning IS "unobservable", so a backend has a name to
	// report the fact with instead of a blank field or a silent drop. Both
	// classes count as egress; they differ in what a reader is being told.
	FamilyClassUnobservable
)

// socketFamilyClasses is the ONE place that decides what each family name in
// this vocabulary denotes. Consumers — cilock's hermeticity filter above all —
// ask ClassifySocketFamily rather than comparing Family against a hand-written
// list of strings, so a family added to the vocabulary is classified once here
// instead of once in every reader that happens to get updated. A reader that
// silently fails to recognise an IP family drops that connection from the
// egress list, and `Hermetic = len(NetworkEgress) == 0` then publishes "there
// was no egress" for a build that fetched over the network.
//
// TestEverySocketFamilyConstantIsClassified fails the build when a family
// constant in this package is missing from this table.
var socketFamilyClasses = map[string]SocketFamilyClass{
	FamilyIPv4:            FamilyClassIP,
	FamilyIPv6:            FamilyClassIP,
	FamilyInetUnspecified: FamilyClassIP,
	FamilyUnix:            FamilyClassUnix,
	FamilyNetlink:         FamilyClassNonRemote,
	FamilyUnspecified:     FamilyClassNonRemote,
	FamilyNotObservable:   FamilyClassUnobservable,
	FamilyVSock:           FamilyClassRemoteNonIP,
	FamilyPacket:          FamilyClassRemoteNonIP,
}

// ClassifySocketFamily reports what a SocketInfo.Family or
// NetworkConnection.Family value denotes.
//
// It is TOTAL over its runtime input, not just over the constants declared
// here: any string a tracer can put in Family — "AF_42", "" — gets a class,
// and a value outside the vocabulary gets FamilyClassUndefined, which a
// consumer must treat as possible egress. That distinction is the whole point.
// A compile-time gate over the declared constants (see
// TestEverySocketFamilyConstantIsClassified) cannot see "AF_42", because no
// constant declares it; only the runtime default can.
func ClassifySocketFamily(family string) SocketFamilyClass {
	return socketFamilyClasses[family]
}

// FamilyIsIP reports whether a Family value denotes IP networking — the single
// question cilock's egress filter asks of a family.
func FamilyIsIP(family string) bool {
	return ClassifySocketFamily(family) == FamilyClassIP
}

// FamilyIsUnix reports whether a Family value denotes a path-named local socket.
func FamilyIsUnix(family string) bool {
	return ClassifySocketFamily(family) == FamilyClassUnix
}

// SocketFamilyClassifications returns a copy of the classification table, so a
// consumer in another module can assert its own filter handles every family
// this attestor can emit rather than the subset its author had in mind.
func SocketFamilyClassifications() map[string]SocketFamilyClass {
	return maps.Clone(socketFamilyClasses)
}

// NetworkConnection records a connect or bind syscall.
//
// Syscall names the operation the observer saw — "connect" (the one cilock
// classifies by destination), "bind", "accept" from the macOS sandbox-report
// backend, "sendto" from the Linux backends (the eBPF backend records every
// datagram, raw and packet send under it, #14821). cilock counts every
// operation except bind and listen as egress; one it does not classify is
// labelled "unclassified-syscall:<op>".
// Family/Address/Port are the
// destination as the observer saw it; where an observer could not see part of
// it, the constants above say so explicitly rather than leaving a zero value to
// be read as fact. A report-based observer that is told a port and never a host
// therefore records HostNotObservable with a real port, and a consumer reads
// that as egress it cannot name — never as egress that did not happen.
type NetworkConnection struct {
	Syscall   string `json:"syscall"`             // "connect", "bind", "accept", "sendto"
	Family    string `json:"family"`              // AF_INET, AF_INET6, AF_UNIX, AF_INET_UNSPECIFIED, AF_UNSPEC
	Address   string `json:"address"`             // IP address, Unix socket path, or HostNotObservable
	Port      int    `json:"port,omitempty"`      // TCP/UDP port (0 for AF_UNIX or when unobserved)
	FD        int    `json:"fd"`                  // socket file descriptor; FDNotObservable when unknown
	Timestamp string `json:"timestamp,omitempty"` // when the syscall was observed
	Hostname  string `json:"hostname,omitempty"`  // TLS SNI hostname (extracted from ClientHello)
	// Ownership qualifies WHO made this connection. Absent: the tracer
	// attributed it to this process by its normal ownership proof.
	// OwnershipUnprovenRunTag: only that the operation happened inside this
	// run's sandbox is proven, not which process made it (see
	// recordTaggedUnprovenEndpoint on darwin). A consumer that wants only
	// attributed endpoints filters on this field; one that ignores it counts
	// the endpoint, which can only add egress, never remove it.
	Ownership string `json:"ownership,omitempty"`
}

// OwnershipUnprovenRunTag marks a NetworkConnection whose report carried this
// run's sandbox tag but whose process could not be proven a member of the
// build's tree (#13402). The same run always also carries an AF_UNOBSERVED
// connect on the root for it, so the run stays non-hermetic.
const OwnershipUnprovenRunTag = "unproven-run-tag"

// DNSLookup records a detected DNS resolution (heuristic: connect to port 53).
type DNSLookup struct {
	ServerAddress string `json:"serverAddress"`
	ServerPort    int    `json:"serverPort"`
}

// NetworkActivity aggregates all network operations for a process.
type NetworkActivity struct {
	Sockets     []SocketInfo        `json:"sockets,omitempty"`
	Connections []NetworkConnection `json:"connections,omitempty"`
	DNSLookups  []DNSLookup         `json:"dnsLookups,omitempty"`
}

// FileWrite records a write to a file descriptor. We track the path
// (resolved from the fd via /proc/pid/fd/N) and bytes written.
type FileWrite struct {
	Path      string `json:"path"`
	Bytes     int    `json:"bytes"`
	Timestamp string `json:"timestamp,omitempty"`
	// dev and ino are the file the kernel wrote, as the tracer observed it
	// (0 when it saw none), and calls the records this one stands for (0 is
	// one). Not on the inline wire: the coalesced companion carries them
	// (trace_v02.go).
	dev, ino uint64
	calls    int

	// The ptrace backend's order and identity evidence for an open that
	// grants a write (recordOpenWrite); absent from the other backends and
	// from write(2) byte records. A reader places a later read of Path on
	// this write only if Replaces, the read's Seq (ReadEvent) is greater
	// than Seq, and the read's Dev and Ino equal these.
	//
	// Seq numbers the open in the trace-wide order the tracer handled its
	// stops (ReadEvent.Seq and DirCreate.Seq count the same events).
	// Replaces is true only if the open emptied the file: O_TRUNC, or an
	// O_CREAT|O_EXCL that succeeded (so the file is new). Anything else can
	// leave earlier bytes in place, and a file empty before an O_CREAT open
	// is no exception: nothing shows the open emptied it. One record per
	// path and file: the earliest replacing open's Seq when there was one,
	// else the first open's.
	Seq      uint64 `json:"seq,omitempty"`
	Replaces bool   `json:"replaces,omitempty"`
	Dev      uint64 `json:"dev,omitempty"`
	Ino      uint64 `json:"ino,omitempty"`
}

// ReadEvent is one open that reads, in the order the ptrace tracer handled
// it. OpenedFiles keeps one digest per path; this keeps every open, so a
// reader can tell a read of bytes that were there before a write from one
// after it. Dev and Ino are the object the open returned, taken from the
// descriptor pinned at the exit stop (a rename over Path later changes what
// the name leads to, not this). Dir is st_mode S_IFDIR on that object.
// Write is true when the open also asked for write access (O_RDWR, read
// from the syscall's registers): the process holds the file as state it
// changes in place, which a reader of an input does not. Additive.
type ReadEvent struct {
	Seq   uint64 `json:"seq"`
	Path  string `json:"path"`
	Dev   uint64 `json:"dev,omitempty"`
	Ino   uint64 `json:"ino,omitempty"`
	Dir   bool   `json:"dir,omitempty"`
	Write bool   `json:"write,omitempty"`
}

// VersionRead is one read of a version of Path: Digest is the content the
// open began on, and Dev, Ino and Gen the file it reached. OpenNs is the
// kernel time of the open, in nanoseconds since the trace's origin
// (write_spans.go); 0 when unknown.
type VersionRead struct {
	Path   string               `json:"path"`
	Digest cryptoutil.DigestSet `json:"digest"`
	Dev    uint64               `json:"dev,omitempty"`
	Ino    uint64               `json:"ino,omitempty"`
	Gen    uint32               `json:"gen,omitempty"`
	OpenNs uint64               `json:"openNs,omitempty"`
}

// DirCreate is a mkdir or mkdirat the kernel completed, with Seq from the
// same counter as ReadEvent.Seq. Dev and Ino are the directory it made only
// when a backend can prove the created object; the ptrace backend cannot (a
// stat of the name after the syscall may find a directory renamed over the
// new one) and leaves them unset, so no read binds to its mkdir.
type DirCreate struct {
	Seq  uint64 `json:"seq"`
	Path string `json:"path"`
	Dev  uint64 `json:"dev,omitempty"`
	Ino  uint64 `json:"ino,omitempty"`
}

// FileRename records a rename/move operation.
type FileRename struct {
	OldPath   string `json:"oldPath"`
	NewPath   string `json:"newPath"`
	Timestamp string `json:"timestamp,omitempty"`
}

// FileDelete records an unlink operation.
type FileDelete struct {
	Path      string `json:"path"`
	Timestamp string `json:"timestamp,omitempty"`
}

// FilePermChange records a chmod operation.
type FilePermChange struct {
	Path      string `json:"path"`
	Mode      uint32 `json:"mode"`    // new permission bits
	SetExec   bool   `json:"setExec"` // true if executable bit was set
	Timestamp string `json:"timestamp,omitempty"`
}

// SyscallEvent records a notable syscall that doesn't fit other categories.
type SyscallEvent struct {
	// FileAtCollectorOpen is a bounded snapshot taken after a file-access report.
	// It does not identify the bytes consumed by the reporting process.
	FileAtCollectorOpen *FileSnapshot `json:"fileAtCollectorOpen,omitempty"`

	Syscall   string `json:"syscall"`          // "memfd_create", "ptrace", "mount", "clone"
	Detail    string `json:"detail,omitempty"` // human-readable detail
	Args      []int  `json:"args,omitempty"`   // raw syscall arguments
	Timestamp string `json:"timestamp,omitempty"`
	// Path is the resolved path the syscall acted on, when known.
	// For mmap, this is the mapped file. For two-fd transfers
	// (copy_file_range, splice, sendfile) this is the SOURCE.
	// Empty when fd → path resolution failed (open event missed,
	// fd inherited from before trace start, etc.).
	Path string `json:"path,omitempty"`
	// TargetPath is the destination side for two-fd transfers
	// (copy_file_range, splice, sendfile). Unused for single-fd
	// syscalls.
	TargetPath string `json:"targetPath,omitempty"`
	// DigestSource tells the verifier where the digest for Path
	// came from, when one exists in OpenedFiles. Possible values:
	//   - "fanotify-open-time" — kernel-synchronous hash at open;
	//     TRUSTED at open time, may differ from bytes-the-tracee-
	//     actually-read for mmap-read files mutated post-open.
	//   - "fanotify-only"      — fanotify hashed the file but the tracer
	//     recorded no open; the digest is in Summary.FanotifyOnlyDigests.
	//   - "collector-open-path-hash" — macOS: hashed from the path when
	//     the collector opened it.
	// (Read-tap, which produced "bpf-streaming", is permanently off; no
	// backend sets that value.)
	//   - "openat-path-hash"   — hashed via /proc/<pid>/fd/<fd> at
	//     openat time; race window between openat and our hasher.
	//   - "" (empty)           — no digest captured (mmap-read with
	//     no prior fanotify hash; zero-copy syscall).
	// Verifiers use this to set their trust threshold per syscall.
	DigestSource string `json:"digestSource,omitempty"`
	// Outcome says whether the backend OBSERVED THIS SYSCALL SUCCEED, or only
	// observed it being ATTEMPTED. Empty means the backend does not
	// distinguish (the Linux backends observe the call itself, so an event
	// there is an event that happened).
	//
	// It exists because `Syscall: "execve"` and a populated Program read as
	// "this image ran" to every consumer, and on the macOS sandbox-report
	// backend that is a claim the channel cannot support: an ALLOW report
	// proves the sandbox PERMITTED the exec, not that execve then returned.
	// A permitted exec can still fail with ENOENT or ENOEXEC after the report,
	// and the return value is not observable. Saying so only in a free-text
	// limitations note leaves a policy no MACHINE-READABLE way to tell the
	// weaker semantics from the stronger, which is the same failure that left
	// ProgramDigest, ExeDigest and OpenedFiles empty on that backend.
	//
	// The field is additive and omitempty, so an older consumer sees exactly
	// the document it saw before; a consumer that needs "did it run" checks
	// this before treating an execve event as an execution.
	Outcome string `json:"outcome,omitempty"`

	// PathDigestAtCollectorOpen is the bytes found AT THE REPORTED PATH WHEN
	// THE COLLECTOR OPENED IT. It is NOT proof of what executed, and the name
	// says so because a shorter one would not.
	//
	// A field called "Digest" beside an exec event reads as "the bytes that
	// ran" to every consumer — which is precisely why this backend leaves
	// ProgramDigest and ExeDigest EMPTY. The same reasoning applies here, so
	// the claim is narrowed in the NAME rather than in a note a policy author
	// may never read: an image-deny policy matching on this is matching an
	// observation of a path, not of an execution.
	//
	// What defeats it, stated rather than implied: the collector opens the
	// path AFTER report delivery, and it follows symlinks. A tracee can exec
	// image A through a symlink, retarget that symlink to a PRE-EXISTING image
	// B before the open, and B is measured for A's event — B's ctime predates
	// the report, so the replacement check passes, and B is unchanged
	// afterwards, so the end-of-run content check passes too. Binding the
	// vnode the kernel actually loaded needs Endpoint Security, which the
	// install-nothing constraint rules out. DigestSource carries the same
	// statement in machine-readable form ("collector-open-path-hash").
	//
	// It is published at all because the per-process fields cannot carry it:
	// ProgramDigest keeps the first exec and ExeDigest the last, and
	// OpenedFiles is path-keyed, so a path exec'd repeatedly over different
	// bytes retains only its final measurement and every intermediate image
	// (A→B→C hides B) is unmeasured anywhere else. Empty when nothing was
	// captured; DigestSource is then "" as well, so an absent measurement
	// reads as a stated gap rather than a borrowed one.
	PathDigestAtCollectorOpen cryptoutil.DigestSet `json:"pathDigestAtCollectorOpen,omitempty"`
}

// FileActivity aggregates all file mutation operations for a process.
type FileActivity struct {
	Writes      []FileWrite      `json:"writes,omitempty"`
	Renames     []FileRename     `json:"renames,omitempty"`
	Deletes     []FileDelete     `json:"deletes,omitempty"`
	PermChanges []FilePermChange `json:"permChanges,omitempty"`

	// writeKeys indexes Writes[:indexed] by (path, dev, ino) for hasWrite.
	writeKeys map[writeRecordKey]struct{}
	indexed   int
	// openRec maps a (path, dev, ino) to the index in Writes of its
	// open-write record (recordOpenWrite).
	openRec map[writeRecordKey]int
}

// writeRecordKey is what hasWrite matches a write record on.
type writeRecordKey struct {
	path     string
	dev, ino uint64
}

// ExeDigestSource values. They say what ExeDigest is a digest OF, which a
// consumer comparing it against an image allowlist has to know: a hash of
// the bytes the kernel mapped is evidence of what executed; a hash of the
// bytes found at the pathname the caller named is evidence of what was at
// that path when we opened it, and those can differ (the file can be
// replaced between exec and our open; a symlink can be retargeted).
//
// Before this field existed the Linux eBPF backend silently stored the path
// hash as ExeDigest whenever /proc/<pid>/exe was already gone, so the signed
// record compared a name on some execs and an image on others with no way to
// tell (cilockd adversary review, 2026-09-07). The field is additive and
// omitempty: an older consumer sees the document it saw before; a consumer
// that needs "what executed" checks this and refuses anything but
// ExeDigestSourceMappedImage.
const (
	// ExeDigestSourceMappedImage: ExeDigest is the sha256 of the image the
	// kernel mapped for this exec.
	//
	// ptrace backend: read from /proc/<pid>/exe through a descriptor whose
	// (device, inode) matched the file the execve event named, while the
	// tracee is stopped at the execve return, so ETXTBSY holds.
	//
	// Linux eBPF backend: the exec event carries the kernel's own record of
	// the image inode at exec (device, inode, ctime, size), captured by
	// sched_process_exec while the loader held the file against writes. The
	// bytes are hashed through one descriptor, and the label is given only
	// when that descriptor's post-read (device, inode, ctime, size) EQUALS
	// the kernel's record, the image's ctime is at least 2 seconds older than
	// the exec (so no later write can have reproduced it), the filesystem is
	// one the kernel serves, and the kernel is not 6.11 or 6.12 (execImageBound,
	// exec_image_binding_linux.go). A rename or unlink of the path cannot
	// change what was hashed; a write after the exec moves ctime away from the
	// record. In-place writes to a mapped image are ETXTBSY-denied on every
	// kernel except v6.11 and v6.12, which the eBPF backend refuses outright.
	ExeDigestSourceMappedImage = "mapped-image"
	// ExeDigestSourcePathHash: the mapped image could not be read and
	// bound to this exec - the process had already exited, or
	// /proc/<pid>/exe no longer was the file the event named because the
	// pid exec'd something else in between - and ExeDigest is a copy of
	// ProgramDigest, the bytes at the pathname the caller passed to execve
	// at the moment the tracer opened it. Not proof of what executed.
	ExeDigestSourcePathHash = "path-hash"
)

// ExeDigestDowngradeReason values. They say WHY a backend that would
// otherwise report a mapped image reported a path hash instead. A downgrade
// is a deliberate act — the producer could not prove the claim, so it
// declined to make it — and a verifier has to be able to tell that apart
// from a producer that simply never populated the field. Empty means "no
// downgrade": either ExeDigestSource is mapped-image, or the backend never
// attempts a mapped-image read at all.
const (
	// ExeDigestDowngradeNotKernelBound: the exec event carries no kernel
	// identity of the image to bind the measurement to. Two cases remain on
	// the Linux eBPF backend:
	//
	//   - the syscall-entry fallback (EXEC_FROM_ENTRY), used when the kernel
	//     has neither the sched_process_exec BTF tracepoint nor the
	//     finalize_exec kprobe. It fires before the kernel has resolved or
	//     mapped anything, so ebpf.ExecveEvent carries only the pathname the
	//     caller passed, and every comparand afterwards is re-derived from
	//     that mutable name;
	//   - an interpreted exec (#! or binfmt_misc): the image the loader mapped
	//     is the interpreter, and the identity the event carries is only a
	//     check on the script the caller named, with no change state.
	//
	// A named image whose proof did not hold is ExeDigestDowngradeUnprotected.
	ExeDigestDowngradeNotKernelBound = "not-kernel-bound"
	// ExeDigestDowngradeUnprotected: the image could not be shown to have
	// stayed write-protected across the whole measurement. Opening the image
	// pins the inode but does not protect its CONTENTS: ETXTBSY forbids
	// writing a file that is mapped executable by a live process, and it
	// lapses as soon as the last executing reference goes away. A hash that
	// completes after the tracee exits can therefore cover bytes that never
	// executed, and a same-size in-place rewrite is invisible to a
	// (device, inode, size) tuple, so the tuple cannot be what rules it out.
	ExeDigestDowngradeUnprotected = "unprotected-measurement"
)

// setProgram records the pathname the caller named together with the digest of
// the bytes at THAT pathname. Both fields always move, so a caller cannot
// update one and leave the other describing something else.
//
// This exists because a caller did exactly that: the eBPF /proc/<pid>/exe
// enrichment replaced Program unconditionally while ProgramDigest stayed
// conditional, and a shell script exec then recorded the INTERPRETER's path
// beside the SCRIPT's digest in signed evidence (Codex review of judge#9045,
// round 4). Restoring the guard that used to hide it would leave the same
// hazard one edit away; pairing the write removes it. Pass a nil digest to
// mean "this path, digest not available" — that is still a consistent record,
// which a stale digest is not.
//
// Every assignment to Program or ProgramDigest goes through here.
func (pi *ProcessInfo) setProgram(path string, digest cryptoutil.DigestSet) {
	pi.Program = path
	pi.ProgramDigest = digest
}

// setExeDigest records the executed-image digest together with the label
// saying what it measures and, when it is a downgrade, why. All three move
// together for the same reason Program and its digest do: a digest whose
// label describes a different measurement is worse than no digest, because
// the label is what a policy trusts.
//
// It is also the per-exec RESET. execve replaces the pid's image outright, so
// digests an earlier exec on this pid recorded describe an image that no
// longer exists; setExeDigest(nil, "", "", execImage{}) at the top of an exec handler
// drops them as a unit.
//
// That reset was missing on the ptrace backend, and the leak it left is the
// one this labelling exists to prevent: exec 1 proves its mapped image and
// writes ExeDigest + mapped-image; exec 2 fails the proof, so the guarded
// write does not fire and the downgrade below it is skipped because ExeDigest
// is non-nil. Exec 2 is then signed carrying exec 1's bytes under the
// strongest label the attestor has. Clearing three fields at three call sites
// by hand is what let that happen, so they move through here instead.
//
// image is the image digest measures, kept only beside a mapped-image label
// (exeImage) and zeroed with every other one, so a reset or a downgrade never
// leaves an earlier exec's image on the record.
//
// Every assignment to ExeDigest, ExeDigestSource, ExeDigestDowngradeReason or
// exeImage goes through here.
func (pi *ProcessInfo) setExeDigest(digest cryptoutil.DigestSet, source, downgradeReason string, image execImage) {
	pi.ExeDigest = digest
	pi.ExeDigestSource = source
	pi.ExeDigestDowngradeReason = downgradeReason
	pi.exeImage = execImage{}
	if source == ExeDigestSourceMappedImage {
		pi.exeImage = image
	}
}

// openOrder is one open as the eBPF tracer saw it (ProcessInfo.openOrder).
type openOrder struct {
	ts          uint64 // kernel time of the open
	tid         int
	nsTid       int    // the thread in cilock's pid namespace, as fanotify names it; 0 unknown
	read, write bool   // readable; with write intent
	id          fileID // the file the open reached (dev, ino, gen); zero when unknown
	// fanSeq is the fanotify permission event this open was hashed for
	// (ebpf.OpenatEvent.FanSeq), 0 when it is bound to none.
	fanSeq uint32
	// created: this open created the file (FMODE_CREATED,
	// ebpf.OpenatEvent.Created), so it began on nothing the process did not
	// write itself.
	created bool
}

type ProcessInfo struct {
	Program       string               `json:"program,omitempty"`
	ProcessID     int                  `json:"processid"`
	ParentPID     int                  `json:"parentpid"`
	ProgramDigest cryptoutil.DigestSet `json:"programdigest,omitempty"`
	Comm          string               `json:"comm,omitempty"`
	Cmdline       string               `json:"cmdline,omitempty"`
	// Argv is Cmdline before its join: one entry per argv element, so a
	// quoted argument holding a space stays one element. Nil when the
	// tracer could not see every boundary (setCmdline); read it through
	// ArgvList. WireArgv decodes only JSON strings, here as on the v0.2 wire.
	Argv      WireArgv             `json:"argv,omitempty"`
	ExeDigest cryptoutil.DigestSet `json:"exedigest,omitempty"`
	// ExeDigestSource says what ExeDigest measures; see the ExeDigestSource*
	// constants. Empty when ExeDigest is empty, and on backends that
	// predate the field or never populate ExeDigest (darwin). A consumer
	// must treat "" beside a non-empty ExeDigest as "unlabelled", not as
	// "mapped image".
	ExeDigestSource string `json:"exedigestSource,omitempty"`
	// ExeDigestDowngradeReason says why ExeDigestSource is path-hash on a
	// backend that would otherwise have reported the mapped image; see the
	// ExeDigestDowngrade* constants. Empty when no downgrade happened. It
	// exists so a verifier can distinguish "the producer declined to claim
	// what it could not prove" from "this producer never populated the
	// field", which otherwise look identical in the signed record.
	ExeDigestDowngradeReason string `json:"exedigestDowngradeReason,omitempty"`
	// DescentUnproven: the eBPF tracer admitted this process on the
	// kernel's pid-number heuristics alone (watched_pids or the ancestor
	// walk), and userspace never saw its parent proven; a reused pid number
	// can put a process outside the build here. Its activity is recorded
	// and flagged (coverage gap processes-group-only) and contributes
	// nothing to the materials, products, cache artifacts or subjects.
	DescentUnproven bool                            `json:"descentUnproven,omitempty"`
	OpenedFiles     map[string]cryptoutil.DigestSet `json:"openedfiles,omitempty"`
	// ReadEvents has one entry per open that reads, uncollapsed, and
	// DirCreates one per completed mkdir; ptrace backend only.
	ReadEvents []ReadEvent `json:"readEvents,omitempty"`
	// VersionReads are this process's reads of a version of a path other
	// than the one OpenedFiles names, each with that version's digest: go's
	// read of link's a.out through its own build-ID rewrite open, beside the
	// rewritten bytes it then copies out (docs/design/planned/
	// ebpf-unhashed-open-identity.md, step 2). Additive on v0.2.
	VersionReads []VersionRead `json:"versionReads,omitempty"`
	// PycSources are this process's reads of a cached .pyc, each with the
	// header the build read and its sibling .py as found at Finalize;
	// PycSourcesOmitted counts those past the cap (pycsources.go). Additive
	// on v0.2.
	PycSources        []PycSource `json:"pycSources,omitempty"`
	PycSourcesOmitted int         `json:"pycSourcesOmitted,omitempty"`
	// Probes are the names this process looked up without opening (stat,
	// access, readlink), deduplicated, and Listings the directories it read
	// to their end (lookups.go). Additive on v0.2; only ptrace fills them
	// today (eBPF is a later change and claims nothing until then), and
	// coverage.lookups says whether the trace recorded every one.
	Probes   []PathProbe  `json:"probes,omitempty"`
	Listings []DirListing `json:"listings,omitempty"`
	// probeSeen dedups Probes. Not attested.
	probeSeen  map[PathProbe]struct{}
	DirCreates []DirCreate `json:"dirCreates,omitempty"`
	// WrittenDigests is not filled by any backend: the BPF write-tap that
	// filled it was removed, and products now come from the recorded writes
	// (FileOps.Writes), fanotify close-write and the path hash
	// (TraceOutputs). It decodes from older attestations and keeps the
	// predicate's shape; do not read it as evidence of a write (#15576).
	// It carried content digests for files the tracee
	// WROTE during the trace, captured via the BPF write-tap (kretprobe
	// on sys_write / pwrite64 returns the bytes the kernel actually
	// transferred). Keyed by absolute path, value is a digest of the
	// bytes the tracee emitted — independent of any other writer or
	// post-close mutation. Distinct from OpenedFiles (which tracks
	// READ digests). A path may appear in both if the tracee wrote
	// AND read it; classification rules use this split to put outputs
	// in products and inputs in materials without conflation.
	WrittenDigests map[string]cryptoutil.DigestSet `json:"writtenDigests,omitempty"`
	// BuildWrittenReads are the paths this process read whose bytes the
	// eBPF born ledger proved the build's own: the file was created by a
	// traced task during the trace, every writer of it since was a traced
	// task, a traced write of it was seen, and every read of the path by
	// this process was of that one file. It is a kernel-observed fact about
	// the inode, not a claim from the path's name, and it holds for hashed
	// and unhashed reads alike. A reader that places a read of a file
	// outside the repository (a go build's $WORK/b001/_pkg_.a) must require
	// it: a path the trace merely also saw written may name a file that
	// predates the build. Empty on the ptrace backend, which has no ledger.
	// Sorted. See build_written_reads.go.
	BuildWrittenReads []string `json:"buildWrittenReads,omitempty"`
	// readWriters is the ledger's view of each path this process read, the
	// weakest over its opens (noteReadWriter). Not attested: BuildWrittenReads
	// is the verdict taken from it.
	readWriters map[string]writerSnapshot
	// readFiles is, for a path whose reads reached more than one file, the
	// ledger's view of each of those files (noteReadFile). Not attested.
	readFiles map[string]*readFileSet
	// FsVerityDigests holds kernel-rooted Merkle root digests for
	// product files where the kernel computed and stored a
	// fs-verity hash. Keyed by absolute path, value is the
	// algorithm + hex digest (e.g. "sha256:abc...def"). The kernel
	// REFUSES to read corrupted blocks on these files, so a
	// verifier can re-read the file with fs-verity enabled and
	// trust the kernel's bit-exact verification.
	// Distinct from WrittenDigests because the Merkle root is NOT
	// the same as a plain SHA-256 over the file content (it's a
	// hash of a Merkle tree over fixed-size blocks).
	FsVerityDigests map[string]string `json:"fsverityDigests,omitempty"`
	// UnhashedOpens carries opens we saw the kernel event for but
	// could NOT hash — typically because the file was unlinked or
	// the process exited between the kernel event and our hash
	// attempt. For each entry the attestation records WHAT path
	// was opened and WHY we couldn't hash it.
	//
	// SECURITY: these entries ARE suspicious. An attacker could race
	// to delete a file after a tracee reads it, leaving an
	// "unhashable" hole the attestation can't audit. Verifiers
	// MUST decide policy on these — they're not silently dropped.
	// Common benign cases:
	//  - gcc unlinking /tmp/cc*.s temp files after use
	//  - Short-lived helper processes that exit before our hasher
	//    pool reaches the event
	// Common adversarial cases:
	//  - Tracee deliberately racing to delete sensitive files
	//  - A read-then-unlink that "launders" content from view
	UnhashedOpens    []UnhashedOpen   `json:"unhashedOpens,omitempty"`
	Environ          string           `json:"environ,omitempty"`
	SpecBypassIsVuln bool             `json:"specbypassisvuln,omitempty"`
	Network          *NetworkActivity `json:"network,omitempty"`
	FileOps          *FileActivity    `json:"fileOps,omitempty"`
	SyscallEvents    []SyscallEvent   `json:"syscallEvents,omitempty"`
	// execFromEntry: the eBPF tracer recorded this process's latest exec from
	// the syscall-entry kprobe fallback, which carries no identity of the
	// image, not from the exec tracepoint or its finalize_exec twin. Not
	// attested; it says which probe produced this record, which the
	// trace-wide execCmdlinesUnread cannot (#16847).
	execFromEntry bool

	// exeImage is the image a mapped-image ExeDigest measures, as the exec saw
	// it (execImage). Zero beside any other label. Not signed: it lets this
	// attestor bind a later decision to what ran (setExeDigest).
	exeImage execImage

	// execMntNs is the inode number of the mount namespace the process ran in
	// at its exec, from the eBPF exec record whatever the image's label (0 on
	// ptrace, the syscall-entry fallback, or a kernel without the field), so a
	// consumer can tell a namespace the build made for itself from the one it
	// started in.
	execMntNs uint32
	// writtenInodes are the files (st_dev, st_ino, i_generation) a write path
	// called by this process returned > 0 on, as the kernel resolved them for
	// that call (eBPF), or through a descriptor pinned across the call
	// (ptrace), and the files an O_CREAT|O_EXCL open of it made (ptrace). Not
	// attested; TraceOutputs reads it to tell a file the command wrote from
	// one it only moved or opened, whatever name each has by then (#15678).
	writtenInodes map[fileID]struct{}
	// writeSpans is, per file generation this process changed through any
	// channel (a write-intent open, a write path, a shared writable
	// mapping), the eBPF kernel time of its first and last change
	// (write_spans.go). V02Process.WriteSpans carries it.
	writeSpans map[fileID]writeSpan
	// writeOpens are the regular files this process opened with write
	// intent (O_WRONLY, O_RDWR, O_CREAT, O_TRUNC or O_APPEND), by the name
	// the open used. Not attested. mergeFanotifyDigests reads it: fanotify's
	// one open-time digest of a path any process could have written is not
	// what any reader of that path read (#14942), so no process's open of
	// the path takes it. A write-only open also leaves a nil OpenedFiles
	// entry; a readable write-open leaves its read record instead, which is
	// why this set exists.
	writeOpens map[string]struct{}
	// openOrder is, per path, every open of it this process made that the
	// eBPF tracer saw, by kernel time, thread and access. Not attested.
	// mergeFanotifyDigests matches it with fanotify's queue order to tell a
	// writer's read-back after its own close-write (writerReadsAfterClose).
	openOrder map[string][]openOrder
	// listenerPID is the process's number in cilock's own pid namespace, the
	// number fanotify reports for it (pid_vnr of the reader), when the tracer
	// records the kernel-global tgid as ProcessID and the two differ: cilock
	// run in a container with its own pid namespace. 0 when the numbers agree
	// or the kernel could not read it (eBPF ns_tgid 0). Not attested.
	// mergeFanotifyDigests joins the handler's per-pid open order by it
	// (fanotifyPID).
	listenerPID int
	// digestFrom is, per path with a digest in OpenedFiles, the file that
	// digest was hashed from when the tracer knows it (an identity-checked
	// eBPF hash, or fanotify's file for its digest). Not attested.
	// markMultiFileReads compares it with the files the opens reached.
	digestFrom map[string]fileID
	// writtenBirths are, for written files the tracer identified through a
	// descriptor it pinned (ptrace), their birth times where the filesystem
	// reports them. An inode number, and on a filesystem with no generation
	// the whole fileID, is reused once its file is unlinked; the birth time
	// of a reused one is the new file's.
	writtenBirths map[fileID]map[time.Time]struct{}
	// mappedInodes are the files this process mapped shared and writable
	// (eBPF). A store through such a mapping is no system call, so the
	// mapping is the only trace of it; but a mapping that never stored
	// leaves the same record, so it is an attempt: it widens the mtime floor
	// and proves no write.
	mappedInodes map[fileID]struct{}
	// permittedWrites are the regular files this process asked the kernel for
	// write permission on (eBPF security_file_permission, MAY_WRITE): the
	// evidence for writes with no byte-counted event. Not attested; it only
	// widens the mtime floor in TraceOutputs.
	permittedWrites []string

	// ExitCode is the wait status of the traced process. For cleanly-
	// exited processes it is the literal exit status. For signal-
	// terminated processes it follows shell convention: 128 + signal
	// number. Zero (omitted from JSON) means "still running when trace
	// ended" or "exit code unknown" — verifiers must not infer
	// successful exit from a missing/zero value.
	ExitCode int `json:"exitcode,omitempty"`
}

// UnhashedOpen records an openat where we observed the kernel event
// but could not produce a digest. Always paired with a Reason so a
// verifier can judge whether the gap is benign or suspicious.
type UnhashedOpen struct {
	Path   string `json:"path"`
	Reason string `json:"reason"` // e.g. "file removed before hash", "process exited"
	// Dev and Ino name the file the open reached (dev in stat(2)'s encoding),
	// and Created says the open created it (FMODE_CREATED), as the eBPF open
	// event reports them (ebpf.OpenatEvent). Zero and false where the tracer
	// cannot say (ptrace), and for an entry that stands for opens of more
	// than one file. Created holds only when every open the entry stands for
	// created the file, so a verifier may read it as: whatever this process
	// read through it, it began on nothing (pushpolicy rule 1, #18055).
	Dev     uint64 `json:"dev,omitempty"`
	Ino     uint64 `json:"ino,omitempty"`
	Created bool   `json:"created,omitempty"`
	// Gen is the opened inode's i_generation, so a reused inode number reads
	// as another file; kept, like Dev and Ino, only while every open the
	// entry stands for reached that generation. OpenNs is the eBPF kernel
	// time of the earliest of those opens (absolute here; V02UnhashedOpen
	// carries it from the trace's origin). Both 0 where unknown (rule 2,
	// #18055).
	Gen    uint32 `json:"gen,omitempty"`
	OpenNs uint64 `json:"openNs,omitempty"`
	// WriterCredit says how the born ledger credited a build-written open
	// (writer_verdict.go): "generation" when the observed write that credit
	// stands on named the open's own generation, "number" when it matched by
	// device and inode number alone (a generation unknown on one side), which
	// a reuse of the number could fool. Empty on an open not credited.
	WriterCredit string `json:"writerCredit,omitempty"`
	// Unread: a path-replaced open whose every read-intent open by this
	// process the eBPF tracer saw released with no read, mapping, clone or
	// ioctl through it, by any task (unread_open.go). The process took no
	// byte of the file through those opens, so the digest it lacks would have
	// stood for nothing it read. False where not proven.
	Unread bool `json:"unread,omitempty"`
	// writer is the born ledger's view of the open (writer_verdict.go); the
	// verdict it feeds is in Reason and diagnostics.capture.writers.
	writer writerSnapshot
	// fold is what joinOpen must remember across joins to stay order-free.
	fold openFold
}

// openFold is the state joinOpen keeps beyond the exported fields: every
// folded open's created ANDed, and whether any open's time was unknown,
// which leaves the order of the opens unknown too. folded says it is set.
type openFold struct {
	folded, createdByAll, timeUnknown bool
}

// joinOpen folds one more open of u's path into u's identity: the entry
// keeps its file only while every open reached that file. Created then says
// the file's generation began with the entry's EARLIEST open, which created
// it: a later open of the same generation (Go's cache reopening the entry it
// just wrote) reads a file that began on nothing, so the join keeps Created.
// That needs a known generation and the order of the opens; with generation
// 0 (a reused inode number would match) or any open's time unknown, Created
// holds only while every open created the file. The result is the same in
// every order of the joins.
func (u *UnhashedOpen) joinOpen(dev, ino uint64, gen uint32, created bool, ns uint64) {
	if !u.fold.folded {
		u.fold = openFold{folded: true, createdByAll: u.Created, timeUnknown: u.OpenNs == 0}
	}
	u.fold.createdByAll = u.fold.createdByAll && created
	u.fold.timeUnknown = u.fold.timeUnknown || ns == 0
	earliest := u.OpenNs
	if u.OpenNs == 0 || (ns != 0 && ns < u.OpenNs) {
		u.OpenNs = ns
	}
	if u.Ino == 0 || u.Dev != dev || u.Ino != ino || u.Gen != gen {
		u.Dev, u.Ino, u.Gen, u.Created = 0, 0, 0, false
		return
	}
	switch {
	case gen == 0 || u.fold.timeUnknown:
		u.Created = u.fold.createdByAll
	case ns < earliest:
		// This open comes first: the generation began with it or before it.
		u.Created = created
	case ns == earliest:
		u.Created = u.Created && created
	}
	// ns > earliest: a later open of the generation the earliest one made.
}

// TraceSummary is the AI-agent and operator-friendly index of a
// trace. Designed so a reader scanning the first ~5 KB of the
// attestation has enough info to decide what to drill into.
//
// All fields are best-effort and omitempty — a non-traced run
// or a trace that produced no events still serializes cleanly
// (Summary itself is omitempty on CommandRun).
type TraceSummary struct {
	// CaptureMode records which data source produced the trace —
	// "ebpf-readtap", "ptrace", or unset for non-traced runs.
	// Verifiers + agents use this to understand trust level.
	CaptureMode string `json:"captureMode,omitempty"`

	// TraceModeDetail is a human-readable hint for the operator,
	// e.g. "eBPF kprobes + read-tap" or "ptrace+seccomp". Optional.
	TraceModeDetail string `json:"traceModeDetail,omitempty"`

	// DurationNs is how long the tracee ran, end-to-end, in
	// nanoseconds. Lets agents triage by elapsed time without
	// computing it from start/end fields elsewhere.
	DurationNs int64 `json:"durationNs,omitempty"`

	// Totals are scalar counts useful for at-a-glance triage.
	Totals TraceTotals `json:"totals"`

	// Outliers flags interesting events worth investigating — the
	// largest file read, the most-frequently-opened path, any
	// security-sensitive syscalls (ptrace, mount, memfd_create).
	// A clean build has all-zero counts here.
	Outliers TraceOutliers `json:"outliers,omitempty"`

	// Diagnostics records data-quality info the operator needs to
	// see immediately — ringbuf drops, partial reads that triggered
	// path-hash fallback, etc. Non-zero values mean the attestation
	// may be incomplete.
	Diagnostics TraceDiagnostics `json:"diagnostics,omitempty"`

	// FanotifyOnlyDigests holds paths fanotify hashed but no process
	// recorded an open for. This happens when BPF dropped the openat
	// event OR the open occurred outside the watched_pids set OR a
	// process that opened the file exited before BPF could record it.
	// The kernel-rooted digest is still authoritative even though we
	// can't attribute it to a specific tracee process. Verifiers
	// SHOULD treat these as "observed in the workspace" without
	// process-tree provenance. Hex-encoded SHA-256.
	FanotifyOnlyDigests map[string]string `json:"fanotifyOnlyDigests,omitempty"`

	// Coverage names the tracer that ran and every known way this trace is
	// incomplete, with the same meaning on every platform. A policy that
	// requires a complete trace checks coverage.complete == true (absent
	// coverage, from an older producer, must fail that check). See
	// trace_coverage.go and docs/design/trace-coverage.md.
	Coverage *TraceCoverage `json:"coverage,omitempty"`

	// ToolStateOpens names the unhashed opens of a toolchain's own state
	// files, with the program that opened them, its digest and the mapping
	// evidence (tool_state.go). Each is still counted in opens-unhashed:
	// cilock cannot tell the real toolchain from a program at the same path,
	// so only a policy that pins the toolchain's digest can admit them.
	ToolStateOpens []ToolStateOpen `json:"toolStateOpens,omitempty"`

	// InterestingPaths is a short list of paths an agent should
	// look at first — anything outside the "normal" build paths
	// (/etc/passwd, /proc/self/environ, etc.) or anything in the
	// security-events list. Capped to ~32 entries.
	InterestingPaths []string `json:"interestingPaths,omitempty"`
}

// TraceTotals is the scalar count summary.
type TraceTotals struct {
	Processes   int `json:"processes,omitempty"`
	UniquePaths int `json:"uniquePaths,omitempty"`
	Reads       int `json:"reads,omitempty"`
	Writes      int `json:"writes,omitempty"`
	Renames     int `json:"renames,omitempty"`
	Deletes     int `json:"deletes,omitempty"`
	Execs       int `json:"execs,omitempty"`
	NetEvents   int `json:"netEvents,omitempty"`
	// Classification breakdown — populated when CaptureProbe path
	// runs (capture-mode=trace). Lets the AI agent see at-a-glance
	// what kind of files the tracee touched without loading the
	// per-process arrays.
	Materials      int `json:"materials,omitempty"`      // distinct files read
	Intermediates  int `json:"intermediates,omitempty"`  // files both written + read
	Products       int `json:"products,omitempty"`       // user-facing outputs
	CacheArtifacts int `json:"cacheArtifacts,omitempty"` // written into cache/temp
}

// TraceOutliers flags noteworthy artifacts. Most are file-event
// outliers; SuspiciousOps is a tally of security-sensitive syscalls
// (ptrace, mount, etc.) that any reader should examine.
type TraceOutliers struct {
	LargestRead   *TraceFileRef  `json:"largestRead,omitempty"`
	MostOpened    *TraceFileRef  `json:"mostOpened,omitempty"`
	SuspiciousOps map[string]int `json:"suspiciousOps,omitempty"`
}

// TraceFileRef points at a specific file mentioned in the trace,
// with the metric that made it interesting.
type TraceFileRef struct {
	Path  string `json:"path"`
	Bytes int64  `json:"bytes,omitempty"`
	Count int    `json:"count,omitempty"`
}

// CaptureDiagnostics is diagnostics.capture: the mechanism each eBPF event
// family was captured with.
type CaptureDiagnostics struct {
	// Open is the open-family capture (openat, openat2, open, creat).
	Open *OpenCaptureDiagnostics `json:"open,omitempty"`
	// Writers is the born ledger's health and verdicts.
	Writers *WritersDiagnostics `json:"writers,omitempty"`
	// Proc is the task each /proc/<n>/ open resolved to and the renames of task
	// names (proc_targets.go).
	Proc *ProcDiagnostics `json:"proc,omitempty"`
	// Admission: how the kernel decided which tasks are the build's (the
	// fork hooks that attached and the counts they kept).
	Admission *ebpf.AdmissionCapture `json:"admission,omitempty"`
	// Preemption is the kernel's preemption model (mode: none, voluntary,
	// full, lazy, rt or unknown): whether a task inside a trampoline program,
	// or a bpf() syscall holding bpf_prog_active, can be preempted.
	Preemption *ebpf.TracingPreemption `json:"preemption,omitempty"`
}

// admission is the eBPF admission report, nil when there is none.
func (c *CaptureDiagnostics) admission() *ebpf.AdmissionCapture {
	if c == nil {
		return nil
	}
	return c.Admission
}

// OpenCaptureDiagnostics is diagnostics.capture.open, ebpf.OpenCapture plus
// ebpf.OpenCaptureCounters. Rank 1 (fentry/fexit) and 2 (raw tracepoint) keep
// no kretprobe instance per call in flight, so a host full of parked opens
// cannot make them miss; rank 3 (kretprobe, maxactive MaxActive) can, and
// probe-events-missed or open-probe-missed counts it.
type OpenCaptureDiagnostics struct {
	Rank      int    `json:"rank"`
	Mechanism string `json:"mechanism"`
	// Symbols are the kernel symbols or syscall names hooked, sorted.
	Symbols []string `json:"symbols"`
	// KretprobeSymbols are the open-family wrappers the kprobe pair still
	// hooks beside rank 1 or 2 (absent from the kernel's BTF, so the fexit
	// could not), whose misses are read the kretprobe way.
	KretprobeSymbols []string `json:"kretprobeSymbols,omitempty"`
	// MissSource is where the missed counts were read: "prog-info",
	// "link-info", "tracefs", or "none" (nothing reports them on this kernel).
	MissSource     string               `json:"missSource"`
	MaxActive      int                  `json:"maxactive,omitempty"`
	Forced         bool                 `json:"forced,omitempty"`
	TriedAndFailed []OpenCaptureAttempt `json:"triedAndFailed,omitempty"`
	// ExitNoEntry: exits that found no entry window and emitted from the
	// registers (openat2's flags then read as O_RDWR). InflightFail: entries
	// that could not open a window. Emitted: events the exit path put on the
	// ring. ScratchFail: opens lost for want of a scratch slot, also counted
	// in ringbufOpenatDrops.
	ExitNoEntry  uint64 `json:"exitNoEntry,omitempty"`
	InflightFail uint64 `json:"inflightFail,omitempty"`
	Emitted      uint64 `json:"emitted,omitempty"`
	ScratchFail  uint64 `json:"scratchFail,omitempty"`
	// X32Opens: x32-tagged open syscalls of the build's tasks the raw
	// tracepoint rank (2) saw. Their capture there is unverified (no matrix
	// kernel has the x32 ABI), so coverage counts them as opens-unrecorded.
	X32Opens uint64 `json:"x32Opens,omitempty"`
	// CountersUnread is why the counters above could not be read, or "".
	// When set they are unknown, not zero: rank 2's x32 count then makes an
	// uncounted opens-unrecorded gap (trace_coverage.go).
	CountersUnread string `json:"countersUnread,omitempty"`
}

// OpenCaptureAttempt is a rank tried before the one that ran, and why it
// could not.
type OpenCaptureAttempt struct {
	Rank      int    `json:"rank"`
	Mechanism string `json:"mechanism"`
	Reason    string `json:"reason"`
}

// TraceDiagnostics records data-quality info. Non-zero values mean
// the attestation has known gaps.
type TraceDiagnostics struct {
	// RingbufOpenatDrops is the count of openat events the BPF
	// ringbuf dropped under pressure. Non-zero means the
	// attestation is missing some opens.
	RingbufOpenatDrops uint64 `json:"ringbufOpenatDrops,omitempty"`

	// RingbufReadTapDrops is the same for read-tap content events.
	RingbufReadTapDrops uint64 `json:"ringbufReadTapDrops,omitempty"`

	// RingbufDropsBy splits RingbufOpenatDrops by cause: a record the
	// events ring refused, by the kind of record (ring-open, ring-exec,
	// ring-fileop, ring-mmap, ring-write, ring-net, ring-other), or an event
	// lost before the ring (stash-full, falloc-undecided, scratch-missing).
	// Absent when the object predates the split or the read failed.
	RingbufDropsBy map[string]uint64 `json:"ringbufDropsBy,omitempty"`

	// PartialReadFallbacks is the count of files where the tracee
	// did a partial read (closed before reading the full file) and
	// the framework fell back to path-hash. Informational only.
	PartialReadFallbacks uint64 `json:"partialReadFallbacks,omitempty"`

	// FallbackHashFailures is the count of INDIVIDUAL openat events
	// where hashing failed (TOCTOUError / TOCTOUMissing). Each such
	// failure is dispatched by recordEBPFOpenat to one of two places:
	//
	//   - If the same path was already cleanly hashed in the same
	//     process: silent drop. The successful capture stands, the
	//     failure is invisible to the verifier. See HashFailureSilentDrops.
	//
	//   - Else: an UnhashedOpens entry with a Reason on the process.
	//     Visible to verifiers — explicit gap with explanation. See
	//     UnhashedOpensTotal.
	//
	// FallbackHashFailures = HashFailureSilentDrops + UnhashedOpensTotal
	// (approximately; the sets aren't perfectly disjoint across procs).
	FallbackHashFailures uint64 `json:"fallbackHashFailures,omitempty"`

	// UnhashedOpensTotal is the total count of UnhashedOpens entries
	// across all per-process records. Each entry has an explicit
	// Reason so verifiers can judge whether a gap is benign (e.g.
	// "file removed before hash" on a temp file) or worth investigating.
	UnhashedOpensTotal uint64 `json:"unhashedOpensTotal,omitempty"`

	// UnhashedOpensPseudoFS counts the UnhashedOpens entries on a
	// kernel-generated filesystem (proc, sysfs, cgroup; reason
	// pseudo-filesystem), which UnhashedOpensTotal leaves out: no package
	// file can be installed there.
	UnhashedOpensPseudoFS uint64 `json:"unhashedOpensPseudoFS,omitempty"`

	// UnhashedOpensBuildWritten counts the UnhashedOpens entries the born
	// ledger proved to have read only bytes the build's own tasks wrote
	// (reason build-written), which UnhashedOpensTotal leaves out: the inputs
	// behind those bytes are already in the read set. Capture.Writers says
	// how the ledger fared.
	UnhashedOpensBuildWritten uint64 `json:"unhashedOpensBuildWritten,omitempty"`

	// UnhashedOpensToolState counts the UnhashedOpens entries that
	// summary.toolStateOpens names (tool_state.go): Go telemetry counters a
	// process mapped shared and writable. They stay in UnhashedOpensTotal
	// and in the opens-unhashed gap; a policy that pins the toolchain's
	// digest may admit them.
	UnhashedOpensToolState uint64 `json:"unhashedOpensToolState,omitempty"`

	// ExecCmdlinesUnread counts execs whose argv the kernel did not
	// deliver (#12594): the entry-kprobe fallback on a kernel without BTF
	// tracepoints, or a failed read. A cmdline shown for such an exec came
	// from /proc afterwards. ExecCmdlinesTruncated counts execs whose argv
	// was longer than the 128 KiB kernel-side buffer; the recorded line is
	// the prefix that fit. Each is a coverage gap.
	ExecCmdlinesUnread    uint64 `json:"execCmdlinesUnread,omitempty"`
	ExecCmdlinesTruncated uint64 `json:"execCmdlinesTruncated,omitempty"`

	// ExecsUndigested counts the eBPF backend's execs with no image digest:
	// a recorded program the collector could not hash (gone before it was
	// reached, an unlinked image whose process had exited or whose
	// /proc/<pid>/exe was another inode), and a descriptor exec whose image
	// the kernel did not name, recorded with no program at all. Each is
	// coverage gap execs-undigested.
	ExecsUndigested uint64 `json:"execsUndigested,omitempty"`

	// EBPFNamesUnverified counts renames, unlinks and chmods the kernel did
	// not name: fentry/security_path_* is not attached on this kernel, its
	// stash was full, or its walk of the object's name could not finish or
	// raced a rename (#13623). They are not recorded (#13423); every one the
	// kernel named is recorded under that name.
	// EBPFNamesMismatched and EBPFNamesCheckedLate counted names checked by a
	// stat after the call. Nothing sets them since #13623 named mutations in
	// the kernel; they stay so the predicate's shape does not change.
	EBPFNamesMismatched uint64 `json:"ebpfNamesMismatched,omitempty"`
	EBPFNamesUnverified uint64 `json:"ebpfNamesUnverified,omitempty"`
	// EBPFUnnamedRmdirs counts successful directory removals the kernel did
	// not name (a directory nested too deep to walk). An rmdir only succeeds
	// on an empty directory, so no file's bytes went with it: counted, and
	// no files gap, unlike EBPFNamesUnverified.
	EBPFUnnamedRmdirs    uint64 `json:"ebpfUnnamedRmdirs,omitempty"`
	EBPFNamesCheckedLate uint64 `json:"ebpfNamesCheckedLate,omitempty"`
	// EBPFMmapsUnnamed counts file-backed mmap reads whose file the eBPF
	// tracer could not name (a descriptor it never saw opened: dup2'd, or
	// inherited from before the trace). Each is a read of an unknown file,
	// which may be missing from the materials (#15576).
	EBPFMmapsUnnamed uint64 `json:"ebpfMmapsUnnamed,omitempty"`

	// EBPFSendHookAttached is true when the security_socket_sendmsg probe
	// attached, so every send of the build reached the trace (#14821).
	// Absent means it did not, or an older producer that had no such probe.
	EBPFSendHookAttached bool `json:"ebpfSendHookAttached,omitempty"`

	// EBPFWriteHooksMissing names the write-path probes (fexit on vfs_write,
	// vfs_writev, vfs_copy_file_range, do_splice_direct, do_splice) this
	// kernel did not take. With any missing, written files were judged by
	// name rather than by the file each write reached (#15678).
	EBPFWriteHooksMissing []string `json:"ebpfWriteHooksMissing,omitempty"`

	// EBPFWriteHooksNotInKernel names the write-path probes not attached
	// because this kernel has no such function and its writes go through
	// another probe (fexit on backing_file_write_iter before 6.8, where
	// overlayfs writes through vfs_iter_write). Information only: not missing,
	// no gap.
	EBPFWriteHooksNotInKernel []string `json:"ebpfWriteHooksNotInKernel,omitempty"`

	// WrittenFilesRecorded counts the write-path events (a write that moved
	// bytes, on a file the kernel named by inode) userspace kept, repeats
	// of one file included. Zero beside unverified products means the
	// kernel reported no write; non-zero means it reported writes that the
	// files at the product paths do not match (ProductsUnverifiedBy).
	WrittenFilesRecorded uint64 `json:"writtenFilesRecorded,omitempty"`

	// PoolHashesDeferredToFanotify counts captured opens the eBPF hasher
	// pool did not hash because fanotify already held the path's digest,
	// which overwrites the pool's at merge anyway.
	PoolHashesDeferredToFanotify uint64 `json:"poolHashesDeferredToFanotify,omitempty"`

	// EventsRejectedByUserspace counts events the kernel emitted that were
	// taken off the stream after the trace stopped, so never recorded;
	// ExecsRejectedByUserspace is the exec subset. Each is evidence the trace
	// does not contain. Userspace no longer rejects an event for its parent
	// being unknown: the kernel's admission stands (EventsAdmittedUnproven).
	EventsRejectedByUserspace uint64 `json:"eventsRejectedByUserspace,omitempty"`
	ExecsRejectedByUserspace  uint64 `json:"execsRejectedByUserspace,omitempty"`
	// EventsAdmittedUnproven counts events the kernel matched by pid-number
	// heuristics (watched_pids or its ancestor walk, not the lineage it marks
	// at fork) whose descent from the build userspace could not prove either.
	// They are in the trace, admitted and flagged. ProcessesGroupOnly counts
	// the distinct processes among them; each is a coverage gap.
	EventsAdmittedUnproven uint64 `json:"eventsAdmittedUnproven,omitempty"`
	ProcessesGroupOnly     uint64 `json:"processesGroupOnly,omitempty"`
	// OpensRecorded counts the opens the trace recorded across every
	// process: processes[].openedfiles entries plus processes[].unhashedOpens.
	// FanotifyOnlyOpens counts the distinct files fanotify hashed for an
	// opener in the build's process group that no traced process recorded
	// (summary.fanotifyOnlyDigests), leaving out the files the kernel opens
	// to exec a recorded program (the program, its image, its ELF
	// interpreter, a #! script's interpreter), which no tracer records as
	// opens. fanotify does
	// not go through the tracer's process filter, so when OpensRecorded is 0
	// and FanotifyOnlyOpens is not, the tracer lost the build's opens
	// (#15543), and coverage carries the opens-unrecorded gap.
	OpensRecorded     uint64 `json:"opensRecorded,omitempty"`
	FanotifyOnlyOpens uint64 `json:"fanotifyOnlyOpens,omitempty"`

	// ProbeEventsMissed counts the times the kernel hit one of the eBPF
	// tracer's kprobes or kretprobes and did not run its program (a return
	// past the kretprobe's maxactive, or a probe that fired while another BPF
	// program ran on that CPU). Each is an event that never reached the ring,
	// so the ring drop counters do not see it. The kernel counts per probe,
	// not per process, so a miss caused by a process outside the build is
	// counted too. ProbesMissedUnmeasured counts the probes whose missed
	// count could not be read: nothing is known about what they skipped, and
	// it is a coverage gap. EntryProbesMissedUnmeasured counts the entry
	// probes that could not be read before Linux 6.7 (nothing reports their
	// count there); an entry probe misses only on BPF recursion, so they are
	// listed without a gap, except under --hardening strict, where they count
	// in ProbesMissedUnmeasured.
	ProbeEventsMissed uint64 `json:"probeEventsMissed,omitempty"`
	// ProbeEventsMissedBy splits ProbeEventsMissed by probe (entry:<symbol>
	// or return:<symbol>) where the kernel reports it per link (Linux 6.7
	// on): which syscall's events were lost, so the loss is no longer of
	// unknown type to a reader.
	ProbeEventsMissedBy         map[string]uint64 `json:"probeEventsMissedBy,omitempty"`
	ProbesMissedUnmeasured      uint64            `json:"probesMissedUnmeasured,omitempty"`
	EntryProbesMissedUnmeasured uint64            `json:"entryProbesMissedUnmeasured,omitempty"`
	// KprobeSkipsUncounted: the kernel (before 6.7, preempting kernel code,
	// capture.preemption) skips kprobe programs with no counter while a
	// preempted bpf() syscall holds bpf_prog_active, so every kprobe-family
	// probe, entry probes included, is in ProbesMissedUnmeasured.
	KprobeSkipsUncounted bool `json:"kprobeSkipsUncounted,omitempty"`

	// The open witness (eBPF backend): fentry/security_file_open runs for
	// every open the kernel completes, whichever syscall made it, and counts
	// each one by the build's tasks (never cilock's own). The tracer hooks
	// only openat and openat2 on amd64, so an open(2), a creat(2) or a compat
	// (ia32) open was lost with no counter moving; musl issues SYS_open on
	// x86_64. OpenWitnessAttached is false when the witness did not run or
	// its counters could not be read: then such opens are not counted
	// (coverage gap opens-unwitnessed). OpenWitnessInWindow counts opens
	// inside a hooked openat/openat2, OpenWitnessExec the exec images and ELF
	// interpreters the kernel opened to exec (recorded by the exec events),
	// OpenWitnessIOWorker the opens run on an io-wq worker for io_uring (not
	// recorded, coverage gap io-uring-untraced), and OpenWitnessUnrecorded
	// every other open: one the tracer did not record (coverage gap
	// opens-unrecorded). OpenWitnessPidfs counts the pidfds the build took
	// (clone with CLONE_PIDFD, pidfd_open): since 6.9 the kernel opens each
	// one through vfs_open on pidfs, outside any open syscall, but a pidfd
	// names a process and has no bytes to read, so it is no input and no gap.
	OpenWitnessAttached   bool   `json:"openWitnessAttached,omitempty"`
	OpenWitnessInWindow   uint64 `json:"openWitnessInWindow,omitempty"`
	OpenWitnessExec       uint64 `json:"openWitnessExec,omitempty"`
	OpenWitnessIOWorker   uint64 `json:"openWitnessIoWorker,omitempty"`
	OpenWitnessUnrecorded uint64 `json:"openWitnessUnrecorded,omitempty"`
	OpenWitnessPidfs      uint64 `json:"openWitnessPidfs,omitempty"`
	// OpenWitnessInternal counts files opened on a kernel-internal mount by a
	// task with no io_uring context: overlayfs reading the layers of a merged
	// directory at getdents and copying a file up at chmod, rename and the
	// like, through the private mounts it cloned. The build's own open of the
	// overlay file is recorded; these are the filesystem's, so no gap.
	OpenWitnessInternal uint64 `json:"openWitnessInternal,omitempty"`
	// OpenHooks (eBPF backend) are the open syscalls this trace records: the
	// kernel entry symbols whose open probes attached or whose syscall the
	// open capture rank records (Capture.Open), sorted (for example
	// __x64_sys_openat, __x64_sys_open, __x64_sys_creat, and the ia32 compat
	// ones where the kernel has them). An open made through any other path is
	// not recorded; the witness counts it (OpenWitness*).
	OpenHooks []string `json:"openHooks,omitempty"`
	// Capture records how the tracer captured what it saw, so a matcher
	// knows which completeness guarantee applies. Nil (absent) for a backend
	// with no capture choice to report, or an older producer.
	Capture *CaptureDiagnostics `json:"capture,omitempty"`
	// Overhead is the tracer's account of the time it put on the build's
	// critical path (overhead.go). Informational; no policy reads it.
	Overhead *OverheadDiagnostics `json:"overhead,omitempty"`

	// HashFailureSilentDrops counts hash failures that did NOT
	// produce an UnhashedOpens entry. Two sub-cases (both counted):
	//   - same path was already cleanly hashed in the same process
	//     (the "caught it elsewhere" case — failure is harmless)
	//   - same path already had an UnhashedOpens entry (the dedup
	//     case — the gap is already recorded; this failure adds no
	//     new information)
	// A high silent-drop count alongside a high FallbackHashFailures
	// total means most failures were retries of paths we already
	// know about. Near-zero silent drops with non-zero
	// FallbackHashFailures means each failure became a verifiable gap.
	HashFailureSilentDrops uint64 `json:"hashFailureSilentDrops,omitempty"`

	// PtraceSyscallStopsLost counts ptrace syscall stops whose registers or
	// arguments could not be read (the thread was killed while stopped).
	// Each is an event missing from the trace; a hard drop for
	// --require-zero-drops.
	PtraceSyscallStopsLost uint64 `json:"ptraceSyscallStopsLost,omitempty"`

	// PtraceSeccomp says how the ptrace tracer ran when its seccomp filter
	// was asked for (CILOCK_PTRACE_SECCOMP=on): "filter" when tracees
	// stopped only on the syscalls the tracer records (followed by what the
	// install changed in the command, such as no_new_privs, and by what it
	// refused), "off: <why>" when the filter could not be installed and
	// every syscall stopped. Absent when the filter was not asked for.
	PtraceSeccomp string `json:"ptraceSeccomp,omitempty"`

	// LookupsObserved names the kinds of lookup this backend's handlers cover
	// on this architecture and kernel (LookupKindProbe, LookupKindListing),
	// and LookupsLost counts the lookups it could not record: past a cap, a
	// name it could not place or re-read, a directory read that did not end.
	// coverage.lookups is derived from the two (lookups.go).
	LookupsObserved []string `json:"lookupsObserved,omitempty"`
	LookupsLost     uint64   `json:"lookupsLost,omitempty"`
	// LookupsInheritedSeccomp: the traced command started under a seccomp filter.
	LookupsInheritedSeccomp bool `json:"lookupsInheritedSeccomp,omitempty"`

	// PtraceIOUringDenied counts io_uring_setup, io_uring_enter and
	// io_uring_register calls the ptrace tracer refused with ENOSYS, so the
	// build used ordinary syscalls instead (CILOCK_PTRACE_IOURING=deny, the
	// default; #15627).
	PtraceIOUringDenied uint64 `json:"ptraceIoUringDenied,omitempty"`
	// PtraceIOUringUntraced counts rings set up, and io_uring_enter and
	// io_uring_register calls that succeeded, under the ptrace tracer: I/O
	// through them is not in the trace. The io-uring-untraced gap.
	PtraceIOUringUntraced uint64 `json:"ptraceIoUringUntraced,omitempty"`
	// PtraceOpenat2Refused counts openat2 calls the ptrace tracer refused
	// with ENOSYS, so the build fell back to openat, whose flags it records
	// (CILOCK_PTRACE_OPENAT2=deny, the default; #14151).
	PtraceOpenat2Refused uint64 `json:"ptraceOpenat2Refused,omitempty"`
	// PtraceOpenat2Unproven counts openat2 calls that ran under
	// CILOCK_PTRACE_OPENAT2=allow and that the kernel opened read-only
	// without O_PATH, whose mode could not be read, that failed (a failed
	// open can still have created its file) or that never reached its exit
	// stop: their O_CREAT and O_TRUNC were
	// read from tracee memory, so a creation or truncation may be missing
	// from the writes. The open-mode-unproven gap.
	PtraceOpenat2Unproven uint64 `json:"ptraceOpenat2Unproven,omitempty"`
	// PtraceFilesReceived counts regular files a traced process received a
	// descriptor of under the ptrace tracer (recvmsg, recvmmsg, pidfd_getfd):
	// each descriptor new after the call, or every call whose table could not
	// be compared. The files-received gap.
	PtraceFilesReceived uint64 `json:"ptraceFilesReceived,omitempty"`
	// PtraceMemoryCrossProcess counts process_vm_readv and process_vm_writev
	// calls under the ptrace tracer that moved bytes to or from a process
	// outside the traced tree, or whose target could not be shown to be in
	// it. The memory-cross-process gap.
	PtraceMemoryCrossProcess uint64 `json:"ptraceMemoryCrossProcess,omitempty"`
	// PtraceClonesUntraced counts clone and clone3 calls under the ptrace
	// tracer that returned a child the kernel reported no ptrace event for
	// (CLONE_UNTRACED): that child and its descendants ran outside the
	// trace. The descendants-unobserved gap.
	PtraceClonesUntraced uint64 `json:"ptraceClonesUntraced,omitempty"`
	// PtraceSetIDBrokered counts execs of a set-id uid/gid map helper
	// (newuidmap, newgidmap) the ptrace tracer ran itself on a task's behalf,
	// because the kernel ignores the set-id bit under an unprivileged tracer
	// (#17182). The task's execve became exit_group(the helper's status);
	// the helper's path, argv and file digest are recorded on the task,
	// what the helper did itself is not. The descendants-unobserved gap.
	PtraceSetIDBrokered uint64 `json:"ptraceSetIdBrokered,omitempty"`

	// PtracePathsResolvedAtEntry counts rename, unlink and chmod names the ptrace
	// tracer resolved through a symlink, a procfs link or `..` at the entry
	// stop: they name what that path reached then, and another process can
	// change the filesystem before the kernel walks it (#13337, #13474, #13608).
	PtracePathsResolvedAtEntry uint64 `json:"ptracePathsResolvedAtEntry,omitempty"`

	// PtraceDescendantsKilled counts processes of the traced tree still
	// running when the command exited. The ptrace backend kills them so none
	// acts after the trace: everything each one did until then is in the
	// trace.
	PtraceDescendantsKilled uint64 `json:"ptraceDescendantsKilled,omitempty"`

	// PtraceDescendantsUnconfirmed counts processes the ptrace backend
	// killed after the command exited but could not confirm dead.
	PtraceDescendantsUnconfirmed uint64 `json:"ptraceDescendantsUnconfirmed,omitempty"`

	// EBPFDescendantsKilled counts processes of the build (the kernel's fork
	// lineage) still running when the command exited. The eBPF backend kills
	// them so none acts after the trace, as ptrace does (#15935).
	EBPFDescendantsKilled uint64 `json:"ebpfDescendantsKilled,omitempty"`

	// EBPFDescendantsUnconfirmed counts processes the eBPF backend found
	// running after the command exited and could not confirm dead or could
	// not check, plus one when the scan for them never completed.
	EBPFDescendantsUnconfirmed uint64 `json:"ebpfDescendantsUnconfirmed,omitempty"`
	// PtraceNameRaces counts opens whose path, as the tracee's memory held it
	// when the tracer read it, named a different file than the one the kernel
	// opened: the tracee rewrote the string between the read and the kernel's
	// own read (#13423). The tracer records the name taken from the kernel's
	// side, and each one is a tamper attempt a policy can refuse.
	// PtraceNamesUnproven counts recorded names that could not be proven: an
	// open whose file was gone or whose descriptor could be replaced, and
	// every rename and unlink (recorded under the name read at entry, which
	// ptrace cannot prove the kernel used).
	PtraceNameRaces     uint64 `json:"ptraceNameRaces,omitempty"`
	PtraceNamesUnproven uint64 `json:"ptraceNamesUnproven,omitempty"`

	// InheritedFiles lists the regular files the build inherited open from
	// before the trace, as "path (fd N, mode)": no tracer or fanotify sees a
	// read or write through them (#15638). Each is a files-inherited gap.
	InheritedFiles []string `json:"inheritedFiles,omitempty"`

	// ClockSteppedBackMs is how far the wall clock fell behind the monotonic
	// clock over the run, in milliseconds, when it fell behind by more than
	// clockStepThreshold: a step (NTP, chrony, settimeofday). Products are
	// judged by file mtime against the start time, so a file written after a
	// backward step can look older than the start and be missed. It is a
	// clock-stepped-back gap.
	ClockSteppedBackMs int64 `json:"clockSteppedBackMs,omitempty"`

	// FanotifyAvailable reports whether the fanotify integrity gate
	// was active for this trace. true = every open under the workspace
	// mount was synchronously hashed by the kernel-blocking handler;
	// false = BPF-only with potential drops.
	FanotifyAvailable bool `json:"fanotifyAvailable,omitempty"`

	// FanotifyEventsHashed is the count of synchronous open events
	// the fanotify handler hashed during this trace. A non-zero
	// value alongside zero RingbufReadTapDrops means content capture
	// was strictly zero-loss.
	FanotifyEventsHashed uint64 `json:"fanotifyEventsHashed,omitempty"`

	// FanotifyDigestsMerged is the count of OpenedFiles entries
	// upgraded from BPF-sourced digests to fanotify-sourced ones.
	// Verifiers can use this as a confidence indicator: high merged
	// count = most digests are kernel-synchronous.
	FanotifyDigestsMerged uint64 `json:"fanotifyDigestsMerged,omitempty"`

	// FanotifyTimeouts is the count of fanotify events where the
	// userspace handler took longer than its budget. Each timeout
	// means the kernel defaulted to FAN_ALLOW (no hash captured);
	// non-zero is a degradation signal.
	FanotifyTimeouts uint64 `json:"fanotifyTimeouts,omitempty"`

	// FanotifyQueueOverflows counts FAN_Q_OVERFLOW events the kernel
	// emitted to signal it dropped fanotify events because our
	// handler fell behind. NON-ZERO = the synchronous-zero-drop
	// promise was violated; the attestation has unknown gaps.
	FanotifyQueueOverflows uint64 `json:"fanotifyQueueOverflows,omitempty"`

	// FanotifyDigestsCapHit counts paths the fanotify handler
	// hashed but couldn't store because the per-trace cap was
	// reached (default 200_000 paths). The hash WAS computed and
	// the tracee was allowed, but the path isn't in the attestation.
	// Non-zero means a pathological workload outran our memory
	// budget; verifiers should treat such attestations as
	// incomplete (the cap-hit count documents how many entries
	// are missing).
	FanotifyDigestsCapHit uint64 `json:"fanotifyDigestsCapHit,omitempty"`

	// CacheReadsSkipped was the count of read opens the eBPF hasher
	// dropped, unrecorded, because the path matched a cache pattern (Go
	// module cache, GOCACHE, temp): every module-cache dependency read was
	// lost from the materials. No read is dropped any more and it is no
	// longer set; it stays so an older attestation still reads.
	CacheReadsSkipped uint64 `json:"cacheReadsSkipped,omitempty"`
	// CacheReadsRecorded counts the eBPF tracer's read opens of paths the
	// cache patterns name, recorded as materials like every other read.
	CacheReadsRecorded uint64 `json:"cacheReadsRecorded,omitempty"`

	// ProductsExcludedAsCache is the count of traced writes the product
	// attestor's cache patterns removed from the product set, with
	// ProductsExcludedByPattern naming the pattern that fired for each.
	// A verifier reading products=0 next to a non-zero count here knows
	// the build DID write files and classification took them, rather
	// than the build having produced nothing. Copied from the product
	// attestor in Finalize.
	ProductsExcludedAsCache   uint64            `json:"productsExcludedAsCache,omitempty"`
	ProductsExcludedByPattern map[string]uint64 `json:"productsExcludedByPattern,omitempty"`
	// ProductsAllExcludedAsCache is set when the cache patterns removed every
	// candidate and no product survived (GapProductsExcludedByCachePattern).
	ProductsAllExcludedAsCache bool `json:"productsAllExcludedAsCache,omitempty"`

	// ProductsUnproven counts the products admitted on their times alone
	// (mtime and ctime at or after the start) that no write the trace saw
	// accounts for: written by a process outside the trace, through a write
	// event that was lost, or only touched (touch -d, chmod), which the
	// times cannot tell apart (GapProductsUnproven). ProductsUnprovenPaths
	// names the first maxProductsUnprovenPaths of them, sorted; the count is
	// exact. Set in Finalize.
	ProductsUnproven      uint64   `json:"productsUnproven,omitempty"`
	ProductsUnprovenPaths []string `json:"productsUnprovenPaths,omitempty"`

	// ProductsUnverified is the eBPF backend's count of the same products:
	// admitted with no written file bound to them by identity. It is kept
	// apart from ProductsUnproven because the eBPF hooks do not yet capture
	// what binds a write to a file incarnation on every filesystem (an
	// overlayfs file has no generation, and no birth time is read), so on
	// such a filesystem every eBPF product is here, admitted as before by its
	// times (GapProductsUnverified). ProductsUnverifiedPaths names the first
	// maxProductsUnprovenPaths, sorted.
	ProductsUnverified      uint64   `json:"productsUnverified,omitempty"`
	ProductsUnverifiedPaths []string `json:"productsUnverifiedPaths,omitempty"`

	// ProductsUnverifiedBy (eBPF) and ProductsUnprovenBy (ptrace) count the
	// same products by why each is not bound to a write, one reason per
	// product, so they add up to ProductsUnverified or ProductsUnproven:
	// not-opened (the file at the path could not be opened as itself: gone,
	// a symlink, unreadable), not-written (no file the trace saw written has
	// its dev and ino), no-generation (one has, and neither FS_IOC_GETVERSION
	// nor a file handle gives the file a generation: overlayfs, a filesystem
	// with no export operations), generation-mismatch (one has, under
	// another generation: a reused inode number), survivor-only (found by
	// the survivor walk, its name in no record and its inode reached by no
	// write the trace saw), digest-mismatch (the
	// written file does not hash to its close-write digest), no-digest (the
	// written file could not be hashed). They tell "the kernel reported no
	// write" from "it reported one the file does not match".
	ProductsUnverifiedBy map[string]uint64 `json:"productsUnverifiedBy,omitempty"`
	ProductsUnprovenBy   map[string]uint64 `json:"productsUnprovenBy,omitempty"`

	// ProductsIdentityOnly counts the signed products proven by the identity
	// of the file the trace saw written (dev, ino, generation) and nothing
	// else. The identity survives every later write to the inode, so it does
	// not exclude a process outside the trace that appended to, truncated or
	// stored through a shared mapping of the file after the build's last
	// write, or linked it over a product's name: the bytes signed may not be
	// the build's (GapProductsOutsiderUnguarded). Set in Finalize, both
	// backends.
	ProductsIdentityOnly uint64 `json:"productsIdentityOnly,omitempty"`

	// ProductsGenerationSource counts the signed products a write the trace
	// saw reached by dev and ino, by where the file's generation was read:
	// ioctl (FS_IOC_GETVERSION), handle (the filesystem's file handle:
	// tmpfs), none (no generation).
	ProductsGenerationSource map[string]uint64 `json:"productsGenerationSource,omitempty"`

	// ProductsBirthBound counts the products bound to a file the trace saw
	// written by dev, ino and birth time alone, on a filesystem that keeps
	// no inode generation (overlayfs, tmpfs). They are products whatever
	// their mtime, and unproven: the birth time comes from the coarse clock,
	// so a file freed and another made in its inode number within one tick
	// is not told apart (GapProductsBirthBound). They are counted in
	// ProductsUnproven too.
	ProductsBirthBound uint64 `json:"productsBirthBound,omitempty"`

	// ProductsDropped counts the files left out of the products although the
	// command opened them for write (a write record by name) and they exist
	// at exit with a ctime at or after the start, judged on the coarse clock
	// a ctime comes from: no write the trace saw reached the file, and its
	// times do not place a change after the fine start, so it may be a file
	// the command wrote through a path no hook counts (FICLONE into an
	// existing file, a lost event) or one it only opened (a lock file the
	// harness wrote a moment before the start). It is not admitted, since
	// either is possible, and not dropped silently (GapProductsDropped).
	// ProductsDroppedPaths names the first maxProductsUnprovenPaths, sorted.
	// Set in Finalize, from TraceOutputs.
	ProductsDropped      uint64   `json:"productsDropped,omitempty"`
	ProductsDroppedPaths []string `json:"productsDroppedPaths,omitempty"`

	// ProductsDeletedBeforeEnd counts the files the build wrote and removed
	// before it ended, left out of the products: a temp file a build deletes
	// is not an output. The file system at export decides (nothing at the
	// path), so a path deleted and written again is not counted, and a
	// failed build is judged the same way. ProductsDeletedObserved is the
	// part whose removal (unlink, rmdir of a directory above it, or a rename
	// away) the trace also recorded; ProductsDeletedPreexisting the part that
	// existed before the command ran. ProductsDeletedPaths names the first
	// maxProductsUnprovenPaths, sorted; the counts are not bounded. Not a
	// coverage gap: the files are gone.
	ProductsDeletedBeforeEnd   uint64   `json:"productsDeletedBeforeEnd,omitempty"`
	ProductsDeletedObserved    uint64   `json:"productsDeletedObserved,omitempty"`
	ProductsDeletedPreexisting uint64   `json:"productsDeletedPreexisting,omitempty"`
	ProductsDeletedPaths       []string `json:"productsDeletedPaths,omitempty"`

	// FanotifyCacheSkips was the fanotify gate's count of opens released
	// without hashing because the path matched a cache pattern. The gate
	// no longer skips them (they are materials) and it is no longer set.
	FanotifyCacheSkips uint64 `json:"fanotifyCacheSkips,omitempty"`

	// FanotifyIgnoreMarksAdded / FanotifyIgnoreMarkErrors report the
	// "hash once" optimization: how many inode
	// FAN_MARK_IGNORE marks were added (each suppresses repeat
	// FAN_OPEN_PERM for one inode until it's modified) and how many such
	// marks failed. High added-count + low EventsHashed on a repeat-heavy
	// build = the in-kernel open-storm collapse is working.
	FanotifyIgnoreMarksAdded uint64 `json:"fanotifyIgnoreMarksAdded,omitempty"`
	FanotifyIgnoreMarkErrors uint64 `json:"fanotifyIgnoreMarkErrors,omitempty"`
	// FanotifyIgnoreMarksRemoved counts ignore marks taken off a file that
	// was written and closed, so its next open is hashed (#15568). Each is a
	// window: an open of that file between the write and the handler seeing
	// the close was not delivered, and a read in it is not a material.
	// FanotifyIgnoreMarkRemoveErrors counts removals the kernel refused;
	// that file's later reads were not delivered at all.
	FanotifyIgnoreMarksRemoved     uint64 `json:"fanotifyIgnoreMarksRemoved,omitempty"`
	FanotifyIgnoreMarkRemoveErrors uint64 `json:"fanotifyIgnoreMarkRemoveErrors,omitempty"`
	// FanotifyUnobservedRewriteWindows counts files outside the workspace
	// and scratch directories that were closed after writing while they
	// held a hash-once ignore mark. A read of such a file during that write
	// (after a store through a shared mapping, before the handler saw the
	// close) was not delivered. Part of the fanotify-rewrite-window gap.
	FanotifyUnobservedRewriteWindows uint64 `json:"fanotifyUnobservedRewriteWindows,omitempty"`
	// FanotifySharedWritesWhileIgnored counts writable shared mappings, seen
	// by the eBPF tracer, of files holding a live ignore mark: reads between
	// the first store and the mark's removal were not delivered. It is the
	// fanotify-rewrite-window coverage gap.
	FanotifySharedWritesWhileIgnored uint64 `json:"fanotifySharedWritesWhileIgnored,omitempty"`
	// FanotifyReaderFailures counts fanotify readers that ended in an error.
	// Each closed the group fd, so the kernel let every open through
	// unobserved from then on: the fanotify-reader-failed gap (#15605).
	FanotifyReaderFailures uint64 `json:"fanotifyReaderFailures,omitempty"`
	// FanotifyKernelDenials counts reads the kernel failed for want of an fd
	// in cilock's table; it answered that event FAN_DENY, so one of the
	// build's opens failed with EPERM: the fanotify-kernel-denied gap.
	FanotifyKernelDenials uint64 `json:"fanotifyKernelDenials,omitempty"`
	// FanotifyPreStartEvents counts events the handler read between arming
	// the marks and learning the build's process group, placed by their
	// group leader's parent (#15892); FanotifyPreStartBuild those placed as
	// the build's; FanotifyPreStartUndecided those it could not place, taken
	// as foreign: the fanotify-pre-start gap.
	// FanotifyPreStartWindowMicros is how long that window lasted.
	FanotifyPreStartEvents       uint64 `json:"fanotifyPreStartEvents,omitempty"`
	FanotifyPreStartUndecided    uint64 `json:"fanotifyPreStartUndecided,omitempty"`
	FanotifyPreStartBuild        uint64 `json:"fanotifyPreStartBuild,omitempty"`
	FanotifyPreStartWindowMicros uint64 `json:"fanotifyPreStartWindowMicros,omitempty"`
	// FanotifyCloseWritesNoFd counts close-writes the kernel delivered with
	// no fd: writes to a file the trace cannot name, in fanotify-events-lost.
	FanotifyCloseWritesNoFd uint64 `json:"fanotifyCloseWritesNoFd,omitempty"`
	// FanotifyInflightStalls counts the times the reader waited at its
	// in-flight cap. Not a gap: the events stayed queued and were read.
	FanotifyInflightStalls uint64 `json:"fanotifyInflightStalls,omitempty"`
	// FanotifyExitedClosesAttributed and FanotifyExitedClosesForeign count
	// the close-writes fanotify read after their closer had exited, decided
	// by the traced process tree: the build's, or not shown to be (a closer
	// the tracer never saw, a pid number that may have had another owner).
	// FanotifyExitedCloserAttributionOff names why none could be the build's
	// this run ("" when they could): no record of who closed each file (the
	// ptrace tracer, or a kernel where fentry/__fput would not attach), or a
	// record that overflowed.
	FanotifyExitedClosesAttributed     uint64 `json:"fanotifyExitedClosesAttributed,omitempty"`
	FanotifyExitedClosesForeign        uint64 `json:"fanotifyExitedClosesForeign,omitempty"`
	FanotifyExitedCloserAttributionOff string `json:"fanotifyExitedCloserAttributionOff,omitempty"`
	// FanotifyExitedClosesUnrecorded counts close-writes read after their
	// closer had exited that the handler could not hold to decide (the
	// digest cap): never attributed, so always part of the gap.
	FanotifyExitedClosesUnrecorded uint64 `json:"fanotifyExitedClosesUnrecorded,omitempty"`
	// FanotifyExitedClosesUnread counts the foreign exited closes the close
	// record did not answer for (no record, no entry, a failed lookup, an
	// unidentified file). A foreign close the record shows is not counted.
	FanotifyExitedClosesUnread uint64 `json:"fanotifyExitedClosesUnread,omitempty"`
	// FanotifyPgidLeaderUnbound counts events from the build's pgid that the
	// gate could not prove were the build's: no pidfd for the build's leader
	// (pidfd_open, Linux 5.3) and the sender not cilock's ptrace tracee. They
	// were treated as foreign: the fanotify-pgid-leader-unbound gap (#15879).
	FanotifyPgidLeaderUnbound uint64 `json:"fanotifyPgidLeaderUnbound,omitempty"`
	// FanotifyLineageAdmitted counts fanotify events admitted because the
	// sender is of the build's fork lineage (the eBPF tracer's task storage,
	// or cilock's ptrace tracer traces it), whatever its process group.
	// FanotifyLineageRejected counts those the lineage showed are not the
	// build's. FanotifyLineageDisputed counts senders in the build's group
	// the lineage disowned, and FanotifyLineageUndecided live senders outside
	// the group whose lineage could not be read: both treated as foreign,
	// and both the fanotify-lineage-undecided gap.
	FanotifyLineageAdmitted  uint64 `json:"fanotifyLineageAdmitted,omitempty"`
	FanotifyLineageRejected  uint64 `json:"fanotifyLineageRejected,omitempty"`
	FanotifyLineageDisputed  uint64 `json:"fanotifyLineageDisputed,omitempty"`
	FanotifyLineageUndecided uint64 `json:"fanotifyLineageUndecided,omitempty"`

	// FsVerityAvailable reports whether fs-verity sealing was active
	// for this trace's workspace FS. true = the kernel computed and
	// stored Merkle roots over product files; false = streaming
	// SHA-256 only.
	FsVerityAvailable bool `json:"fsVerityAvailable,omitempty"`

	// FsVerityFilesSealed counts files where fs-verity sealing
	// succeeded. Each represents a product whose digest is now
	// Merkle-rooted and the kernel will refuse to read corrupted
	// blocks downstream — tamper-evident.
	FsVerityFilesSealed uint64 `json:"fsVerityFilesSealed,omitempty"`

	// FsVeritySealFailures counts attempted seals that failed for
	// reasons other than "FS doesn't support" (which is the probe
	// path). Non-zero suggests a real issue worth investigating.
	FsVeritySealFailures uint64 `json:"fsVeritySealFailures,omitempty"`

	// Darwin carries the macOS sandbox-report backend's data-quality
	// counters. Nil on every other platform (and on darwin runs that were
	// not traced), so it costs a Linux attestation nothing.
	Darwin *DarwinTraceDiagnostics `json:"darwin,omitempty"`

	// ES carries the macOS Endpoint Security backend's stream record
	// (es_coverage.go). Nil on every other backend.
	ES *ESTraceDiagnostics `json:"endpointSecurity,omitempty"`
}

// UnprovenExec is one observed exec whose process could not be tied to the
// traced root: see DarwinTraceDiagnostics.UnprovenExecs.
//
// It is a GAP — a pid and a time — and carries NO image identity of any
// kind. The report stream is machine-wide and an unproven pid's owner is
// unknown by construction (unproven means "we could not read whose it is"),
// so publishing the image's path hash or its content digest would disclose
// that another user of this machine ran something. Being able to read a
// world-readable binary is not permission to say who executed it. A policy
// that forbids an image fails closed on a non-empty list instead.
type UnprovenExec struct {
	PID       int    `json:"pid"`
	Timestamp string `json:"timestamp,omitempty"`
}

// DarwinTraceDiagnostics reports what the macOS sandbox-report tracer saw and,
// more importantly, what it could NOT prove. The backend observes a
// machine-wide report stream and admits a process only on kernel-read
// evidence, so a verifier needs the size of the discard pile to judge whether
// a small tree means "little work" or "little attribution".
type DarwinTraceDiagnostics struct {
	FileReadsObserved bool `json:"fileReadsObserved"`
	// FileReadHeartbeats counts the in-band read heartbeats the session's
	// probe completed while the command ran; FileReadHeartbeatsLost counts
	// the ones whose reports never arrived. Each heartbeat travels the same
	// report channel as the build's reads, so a lost heartbeat means the
	// channel dropped reports during this run: the read events (and any
	// material taken from them) are incomplete by an unknown amount, and the
	// file-reads-lost coverage gap says so. Zero lost is evidence, not proof:
	// a loss rate r over n heartbeats goes unseen with probability (1-r)^n.
	FileReadHeartbeats     uint64 `json:"fileReadHeartbeats,omitempty"`
	FileReadHeartbeatsLost uint64 `json:"fileReadHeartbeatsLost,omitempty"`
	// FileReadHeartbeatMonitor is why the read-loss monitor did not measure
	// the whole run (it could not start, its probe died, its counter was
	// unreadable); empty when it did. Non-empty is the file-reads-lost gap:
	// zero lost heartbeats from a monitor that did not run is not evidence.
	FileReadHeartbeatMonitor string `json:"fileReadHeartbeatMonitor,omitempty"`
	// FileReadRateExceeded counts 100 ms process-windows in which one process's read
	// reports passed the rate above which the channel was measured to drop
	// that process's reports without any record (a loss the heartbeat, being
	// another process, does not see). Non-zero declares the read events
	// possibly incomplete (gap file-reads-rate-exceeded).
	FileReadRateExceeded    uint64 `json:"fileReadRateExceeded,omitempty"`
	FileReadReports         uint64 `json:"fileReadReports,omitempty"`
	UnprovenFileReadReports uint64 `json:"unprovenFileReadReports,omitempty"`
	FileContentScope        string `json:"fileContentScope,omitempty"`
	// FileReadDependencyScopes are the directories outside the workspace
	// (dependency caches, toolchain roots) whose reads were also reported,
	// digest-only. Their read digests become materials when the run declared
	// no read loss (TraceInputs).
	FileReadDependencyScopes []string `json:"fileReadDependencyScopes,omitempty"`

	// ExecReports / ForkReports are the reports attributed to this build.
	ExecReports uint64 `json:"execReports,omitempty"`
	ForkReports uint64 `json:"forkReports,omitempty"`

	// UnattributedReports counts exec/fork reports DROPPED because this
	// build's ownership of the process could not be proven — most often
	// another sandbox user on the same machine. Dropping is deliberate:
	// counting a stranger's work as this build's is the failure that would
	// let an agent pass a gate by starting a decoy build.
	UnattributedReports uint64 `json:"unattributedReports,omitempty"`

	// UnprovenPIDs counts processes whose kernel facts could not be read
	// before they disappeared. Each one is a process this attestation does
	// NOT describe in the tree; what it was seen to exec is in UnprovenExecs.
	UnprovenPIDs uint64 `json:"unprovenPids,omitempty"`

	// UnprovenExecs lists the exec reports of those unproven pids: the image
	// the kernel says was loaded, the digest pinned at report time when the
	// image could be pinned, and the pid — but NO parent edge, because none
	// was read. This is the third bucket between "this build's" and
	// "dropped". A child that execs and exits inside the report channel's
	// delivery latency loses the kernel-fact poll — measured 2026-08-27 on
	// macOS 15/arm64 under load at 25–38% of the children of a 1,500-way
	// fork storm — and dropping those reports would let exactly such a child
	// make its exec vanish from the evidence. Listing them without
	// attribution states what was observed and what was not: the exec
	// happened under this machine's sandbox report channel, and it MAY be
	// another sandbox user's. A policy that forbids an image anywhere in the
	// tree must fail closed on this list too; a policy that needs a complete
	// tree requires unprovenPids == 0. Capped at maxUnprovenExecs, with the
	// overflow counted in UnprovenExecsOmitted.
	UnprovenExecs []UnprovenExec `json:"unprovenExecs,omitempty"`

	// UnprovenExecsOmitted counts unproven exec reports past the cap, so a
	// bounded list cannot read as a complete one.
	UnprovenExecsOmitted uint64 `json:"unprovenExecsOmitted,omitempty"`

	// ExecDigestBinding states what an exec digest on this backend is bound
	// to: "path-at-collector-open-time" — the bytes at the reported path when the
	// report arrived, verified unchanged at the end of the run — and never
	// the vnode the kernel loaded. A verifier that needs the executed bytes
	// proven must not read programDigest here as that proof.
	ExecDigestBinding string `json:"execDigestBinding,omitempty"`

	// CollectorRecordsUnreadable counts NDJSON records from `log stream` that
	// could not be decoded AT ALL — the line was not valid JSON, so neither
	// its pid nor whether it was even a sandbox report could be read.
	//
	// It is kept separate from UnparsedRecords, which means "unreadable and
	// PROVABLY a stranger's". Ownership here is not proven foreign; it is
	// UNKNOWN, and unknown fails toward ours everywhere else in this backend.
	// A malformed record also usually means the stream was truncated, which
	// is a data-loss event whoever it belonged to. Non-zero refuses the
	// trace: this build's exec or connection may be inside the record nobody
	// could read.
	CollectorRecordsUnreadable uint64 `json:"collectorRecordsUnreadable,omitempty"`

	// UnparseableOwnReports counts kernel sandbox reports the parser could
	// not read whose pid is this build's or undecidable. Non-zero refuses
	// the trace: an exec or a connection may be missing from the evidence.
	// (A stranger's unreadable report is counted in UnparsedRecords.)
	UnparseableOwnReports uint64 `json:"unparseableOwnReports,omitempty"`

	// UnresolvedAncestry counts processes whose own facts were read but
	// whose parent chain runs into a process nothing could be read about —
	// an intermediate that exited before its poll, or an unseen ancestor
	// that appeared after the root started. Readable facts prove one edge,
	// not non-descent, so these are UNPROVEN rather than foreign: network
	// fails toward non-hermetic, execs are listed in unprovenExecs.
	UnresolvedAncestry uint64 `json:"unresolvedAncestry,omitempty"`

	// UnobservedDescendants counts processes the kernel process table showed
	// attached to this build at exit — started after the root, parented by
	// a tree member or in the root's process group — that never produced a
	// report: a forked child that neither exec'd nor touched the network.
	// They are not in the tree (nothing was observed of them) and one still
	// running when the command exits refuses the attestation. A detached
	// child whose parent already exited hangs off launchd and cannot be told
	// from an app launched mid-build; that residual is stated in the note.
	UnobservedDescendants uint64 `json:"unobservedDescendants,omitempty"`

	// ReparentedAfterRoot counts processes that appeared after the root
	// started and hang off launchd: a descendant whose intermediate parent
	// exited before its facts were read (double-fork, setsid), or an app the
	// user launched mid-build. A readable ppid of 1 does not prove
	// non-descent, so these are classified UNPROVEN rather than foreign —
	// their network fails toward non-hermetic and their execs are listed in
	// unprovenExecs — and one still running when the command exits refuses
	// the attestation outright.
	ReparentedAfterRoot uint64 `json:"reparentedAfterRoot,omitempty"`

	// GroupOnlyPIDs counts processes that shared the traced root's process
	// group while their kernel-read parent chain never reached the root, and
	// were therefore EXCLUDED from the tree.
	//
	// Process-group membership is not proof of descent: POSIX setpgid lets any
	// process in the same session join an existing group, so admitting a pid on
	// group equality alone would let a helper an agent controls put its execs
	// and its network connections into a signed tree with one syscall and no
	// parent edge. Excluding them makes the tree smaller than reality in one
	// legitimate case — a process whose parent exited before the poll, leaving
	// it reparented to launchd — so the number is published rather than
	// dropped: it is the size of what this attestation declines to claim.
	GroupOnlyPIDs uint64 `json:"groupOnlyPids,omitempty"`

	// CoalescedDuplicates counts repeats the kernel folded into a single
	// report ("N duplicate reports for ..."). The events happened; only the
	// per-occurrence detail was collapsed by the logging layer.
	CoalescedDuplicates uint64 `json:"coalescedDuplicates,omitempty"`

	// ImagesUnhashed counts exec'd images whose bytes could not be pinned or
	// digested, so their Program/Exe digests are absent rather than guessed.
	ImagesUnhashed uint64 `json:"imagesUnhashed,omitempty"`

	// Argv0Normalized is true when the sandbox wrapper handed the traced
	// command its RESOLVED PATH as argv[0] where the caller had asked for a
	// bare name — the ordinary shape of exec.Command, and not refusable
	// without refusing nearly every invocation, but visible because a
	// program can read argv[0] to choose behaviour or find its resources.
	// An argv[0] naming a different executable, or an empty one, is refused
	// outright rather than recorded here.
	Argv0Normalized bool `json:"argv0Normalized,omitempty"`

	// ObservedChildren counts the distinct non-root pids this build was seen
	// to have: members, pids whose facts could not be read, and the ones the
	// exit sweep found. It is published BESIDE ForkReports, never subtracted
	// from it — a posix_spawn child emits no fork report and would cancel a
	// genuinely missing one, so the difference is not exact. A policy that
	// needs a complete tree compares the two itself: disagreement proves
	// incompleteness, agreement proves nothing.
	ObservedChildren uint64 `json:"observedChildren,omitempty"`

	// AttributedExecsUndigested counts execs INSIDE the tree that carry no
	// image digest: the image was gone before its report arrived, exceeded
	// the pin bound, or was rewritten in place after it ran. Non-zero refuses
	// the attestation — an exec that is signed without a digest is a hole an
	// image-deny policy walks straight through — so a verifier only ever
	// sees zero here; the field documents the rule.
	AttributedExecsUndigested uint64 `json:"attributedExecsUndigested,omitempty"`

	// UnparsedRecords counts log records that did not decode. Non-zero means
	// the report format moved under us and this backend needs revisiting.
	UnparsedRecords uint64 `json:"unparsedRecords,omitempty"`

	// NetworkObserved states that the network report channel was ASKED FOR and
	// PROVEN TO DELIVER, for both operation classes a verdict keys on. cilock
	// refuses to derive hermeticity from a backend that answers false, because
	// an empty egress list from an observer that never watched is not evidence
	// of anything.
	//
	// BOTH HALVES ARE REQUIRED, and each answers a different way of being
	// wrong:
	//
	//  1. The profile THIS RUN applied asked the kernel to narrate network
	//     operations. Computed from the applied profile at run time, never
	//     asserted, so deleting the report rule flips this to false and the
	//     claim is withheld rather than silently inherited.
	//  2. A live probe pair actually got reports back — an ACCEPTED INBOUND
	//     connection from a listener probe and an OUTBOUND connect from a
	//     connector probe, both registered so neither one's traffic is ever
	//     booked as the build's. The profile text proves intent, not delivery:
	//     a backend that accepted the profile and then emitted no network
	//     events would otherwise hand back an empty egress list for a build
	//     that fetched the world.
	//
	// Proving ONE class is not enough and that was a live gap until the pair
	// existed: cilock counts an outbound connect as a fetch AND an accepted
	// inbound connection as an undeclared input channel, so an outbound-only
	// proof let this field be true while inbound reports never arrived at all.
	//
	// Emitted even when false: a missing field must not be readable as "true".
	NetworkObserved bool `json:"networkObserved"`

	// NetworkHostsObservable is FALSE on this backend, always, and says the
	// single most important thing a verifier needs in order to read the
	// endpoint list correctly: IT IS PORT-ONLY BY CONSTRUCTION.
	//
	// The Seatbelt report names the filter that matched, not the destination.
	// Measured on macOS 15.7.7/arm64: a connection to the literal IP
	// 93.184.215.14 with no DNS in the path still reports `remote:*:443`, an
	// IPv6 connection reports the same shape as IPv4, and a loopback
	// connection is indistinguishable from an external one. Every IP endpoint
	// in processes[].network.connections therefore carries the address
	// "(host-not-observable)" with a real port. A verifier must not read that
	// as a resolved name, and must not read a short endpoint list as a
	// narrowly-scoped build. Emitted even when false.
	NetworkHostsObservable bool `json:"networkHostsObservable"`

	// NetworkReports counts network operations attributed to this build.
	NetworkReports uint64 `json:"networkReports,omitempty"`

	// NetworkReportsUnattributed counts network reports DROPPED because the
	// reporting process was PROVEN foreign: its kernel facts were read and
	// its parent chain does not reach this build's root, or the report does
	// not carry this run's tag and so was narrated under another sandbox's
	// profile (macOS forbids a second profile inside this run's). The stream is
	// machine-wide and every other sandboxed process on the Mac narrates its
	// own traffic, so this pile is normally large and is normally other
	// people's connections — which is exactly why they must not be counted as
	// this build's egress. A run whose profile asked for no network reports
	// (networkObserved false) puts EVERY network report here: its own
	// processes cannot emit one, so all of them are some other sandbox's.
	NetworkReportsUnattributed uint64 `json:"networkReportsUnattributed,omitempty"`

	// NetworkReportsUnprovenOwnership counts network reports whose OWNERSHIP
	// COULD NOT BE DECIDED: the reporting pid's kernel facts were gone before
	// the poll (a child that connected and exited inside the delivery
	// window), or the pid was a recycled canary pid. These are the opposite
	// of the pile above and get the opposite treatment: "might be ours" must
	// not become "was not ours", so each OUTBOUND one is also recorded on the
	// root as a FamilyNotObservable connection — egress nobody could describe
	// — which cilock's filter counts against hermeticity. A verifier reading
	// a non-zero value here knows the verdict failed closed on attribution,
	// not that a destination was seen.
	NetworkReportsUnprovenOwnership uint64 `json:"networkReportsUnprovenOwnership,omitempty"`

	// NetworkReportsWithoutDestination counts IN-TREE outbound reports for
	// which the kernel named no destination at all — a bare `network-outbound`
	// line. Measured: a process that called getaddrinfo() and never connected
	// produced exactly this line plus the mDNSResponder socket connect, so in
	// the benign case the shape is the name-RESOLUTION path.
	//
	// These COUNT as egress, recorded under FamilyNotObservable: the kernel
	// proved an outbound operation happened and named nothing about it, and an
	// operation nobody could describe cannot be certified as one that reached
	// nothing. The benign reading does not rescue it either — name resolution
	// is a two-way remote channel (queried names leave the machine, answers
	// arrive as undeclared inputs). The consequence is that a macOS build
	// which resolves a hostname is non-hermetic HERE, exactly as a Linux
	// build whose resolver traffic is observed as real sockets is; a policy
	// that accepts resolution can waive the labelled entry with its eyes
	// open. The counter sizes this pile separately so a verifier can tell
	// resolver-shaped noise from format drift (the counter below).
	NetworkReportsWithoutDestination uint64 `json:"networkReportsWithoutDestination,omitempty"`

	// NetworkReportsUnrecognizedDestination counts in-tree reports whose
	// destination field this parser did not understand. Unlike the bare shape
	// above these DO count as egress, with an unnameable host: an unrecognized
	// shape is precisely the case where absence of understanding must not
	// become absence of egress. Non-zero means the report format moved and
	// this backend needs revisiting.
	NetworkReportsUnrecognizedDestination uint64 `json:"networkReportsUnrecognizedDestination,omitempty"`

	// PidReuseDetected counts pids observed to change INCARNATION (kernel
	// start time) mid-session. A recycled pid's cached ancestry belongs to a
	// dead process, so its facts are poisoned to unproven the moment the new
	// incarnation is seen: the new process cannot inherit the old chain (that
	// would let a pid-wrapping build put a stranger's work in the signed
	// tree), and events under that pid thereafter fail toward non-hermetic
	// (network) or toward a smaller tree (exec). Non-zero means the pid space
	// wrapped while the build ran — rare, and worth a verifier's attention.
	PidReuseDetected uint64 `json:"pidReuseDetected,omitempty"`

	// DeniedReports counts in-tree operations the sandbox REFUSED — deny(N)
	// reports. A denied exec loaded no bytes and a denied connect reached
	// nothing, so these enter no tree node and no egress list; recording a
	// refused attempt as an executed image would let a no-op build imitate an
	// expected process tree by running its "work" under a deny-everything
	// nested profile. The count is published so a verifier can see that
	// something tried. The observation profile itself allows everything, so
	// denies here come from a nested sandbox a descendant applied.
	DeniedReports uint64 `json:"deniedReports,omitempty"`

	// ForgedRecords counts log records that PARSED as sandbox reports but did
	// not come from the kernel, and were therefore refused.
	//
	// os_log is an ordinary API: any process can emit a line whose text reads
	// like a sandbox report. Provenance — processID 0, userID 0, /kernel, the
	// Sandbox kext as sender — is what separates a real report from an imitation,
	// and a user process cannot forge processID 0 because the logging system
	// stamps it from the emitter's real identity.
	//
	// Surfaced in the SIGNED predicate rather than merely logged, because a
	// non-zero value means something was writing sandbox-shaped messages while
	// this build ran. That is a bug or an attack, and a verifier should be able
	// to see it without access to the machine.
	ForgedRecords uint64 `json:"forgedRecords,omitempty"`

	// Note states the backend's blind spots inside the signed predicate, so
	// a verifier reading a stored attestation does not have to consult our
	// source to know what an absent field means here.
	Note string `json:"note,omitempty"`
}

type CommandRun struct {
	// readSetRecorder, when set, replaces c.Start and c.Wait on an untraced
	// run; readSet is what it saw (nil when it could not start).
	readSetRecorder readset.Recorder
	readSet         *readset.ReadSet
	readSetWall     time.Duration
	// traceSplitThreshold and trace are the trace sidecar's state
	// (trace_sidecar.go); trace is non-nil only on a run that split.
	traceSplitThreshold int
	traceOut            *traceSplit
	// traceSkeletonNext signs the skeleton in the newest shape (skeletonNext);
	// off, the shape the latest released verifier reads.
	traceSkeletonNext bool

	Cmd      []string `json:"cmd"`
	ExitCode int      `json:"exitcode"`

	// Summary is a top-level scannable view of the trace. Designed
	// for AI agents and operators who need to triage a build without
	// loading the full processes[] array (which can be 20+ MB on a
	// large parallel build). Populated by the trace path; empty in
	// non-traced runs. Serialized BEFORE the heavy fields so a
	// streaming JSON reader hits the summary in the first few KB.
	Summary *TraceSummary `json:"summary,omitempty"`

	Stdout    string        `json:"stdout,omitempty"`
	Stderr    string        `json:"stderr,omitempty"`
	Processes []ProcessInfo `json:"processes,omitempty"`

	// Scripts are the interpreted scripts and makefiles this command executes,
	// resolved from argv and hashed BEFORE the command runs. Independent of
	// tracing: it works on every platform, including those where no kernel
	// tracing backend exists, and it survives the caller deleting a temp
	// wrapper script once the step completes.
	Scripts []ScriptRef `json:"scripts,omitempty"`

	// Program is the program argv[0] started: the path the exec's own lookup
	// resolved, the real path read back from the hashed descriptor, and the
	// sha256 of its bytes. Written on every run, traced or not, on every
	// platform (program_record.go). Nil only when no command started, and then
	// there is no attestation to carry it.
	Program *ProgramRef `json:"program,omitempty"`

	// keyGuard is the signer's anti-tamper state read back at Attest time
	// (see readHardening). It is copied into the v0.2 `_meta.keyGuard` block
	// by ToV02 and restored by FromV02, so it travels INSIDE the signed
	// predicate as non-forgeability evidence. Never marshaled directly (it is
	// unexported); the v0.1 wire shape never carried it.
	keyGuard *V02KeyGuard

	// childEnv records whether the wrapped command's environment had the CI
	// OIDC credential variables withheld (see ci_oidc_env.go). Set by runCmd,
	// carried in the v0.2 `_meta.childEnv` block like keyGuard.
	childEnv *V02ChildEnv
	// childEnv0 is the environment the wrapped command was started with;
	// tool_state.go places the toolchain's state directories from it.
	childEnv0 []string

	// secrets finds this run's secret environment values in recorded text
	// (secret_values.go). Set by runCmd; nil is the identity.
	secrets *secretValues
	// inheritCIOIDC is WithInheritCIOIDCCredentials: the explicit opt-out.
	inheritCIOIDC bool
	// withholdSignerCreds is WithWithholdSignerCredentials.
	withholdSignerCreds bool
	// commandEnv is WithCommandEnv: variables only the wrapped command gets.
	commandEnv map[string]string

	// keepArgs is --attestor-command-run-keep-arg: the argv elements the
	// URL-userinfo scrub leaves as they are, sorted and deduplicated
	// (keep_arg.go). argvKept is the signed record of it, carried in the v0.2
	// `_meta.argvKept` block like childEnv.
	keepArgs []string
	argvKept *V02ArgvKept
	// host is the traced run's kernel and process context, read before the
	// build starts (host_context.go), carried as _meta.host.
	host *V02Host
	// resources is what the command cost (resources.go), carried as
	// _meta.resources. resProbe reads it around the command's start and reap;
	// waitState is the command's wait status when c.Wait reaped it.
	resources *V02Resources
	resProbe  *resourceProbe
	waitState *os.ProcessState
	// tracee is what the traced build was started with (dropTracedPrivileges),
	// carried as _meta.host.tracee.
	tracee *V02HostTracee
	// traceeExecUnreadable is why tracee.exec could not be read
	// (recordTraceeExec), carried as _meta.host.unreadable["tracee.exec"].
	traceeExecUnreadable string
	// traceBackendReason says why resolvedTraceBackend was chosen.
	traceBackendReason string

	silent        bool
	materials     map[string]cryptoutil.DigestSet
	enableTracing bool

	// scriptCapture selects script/makefile capture depth. The zero value is
	// the empty string rather than a valid mode, so scriptCaptureMode()
	// resolves it to the identity default instead of silently disabling
	// capture for every caller that predates this option.
	scriptCapture    ScriptCaptureMode
	traceFileContent bool
	// scriptGuard, when set, vets the captured scripts before the command runs.
	scriptGuard func([]ScriptRef) error

	// traceeWorkdir is the working directory the tracee actually ran
	// with — populated by runCmd just before exec.Command starts.
	// TraceOutputs uses it to resolve relative paths in fileOps.Writes /
	// Renames (e.g. atomic-rename target "bin/gh") to absolute paths
	// the verifier can match. os.Getwd() at attestation time isn't
	// reliable: cilock may chdir between runCmd and the post-trace
	// summary build, and ctx.WorkingDir() may be empty when the
	// caller didn't pass one explicitly.
	traceeWorkdir string

	// traceStartTime is the wall-clock time captured just before
	// exec.Command starts. The stat-fallback in TraceOutputs uses it
	// to distinguish pre-existing files (mtime < traceStartTime) from
	// files actually modified during the trace (mtime >= traceStartTime).
	// Critical when write-tap misses an overwrite — without this we'd
	// hash a pre-build file and falsely emit it as a product.
	traceStartTime time.Time

	// traceStartCoarse is CLOCK_REALTIME_COARSE read just before
	// traceStartTime (coarseNow; zero where there is no such clock). A file's
	// mtime is stamped from the coarse clock, which lags the fine clock
	// traceStartTime came from by up to a tick, so a file the command wrote a
	// moment after the start can carry an mtime before traceStartTime. A path
	// the command wrote bytes to is judged against this reading instead
	// (writeFloor) so that lag cannot drop it as pre-existing (#15639).
	traceStartCoarse time.Time

	// prePaths is the set of absolute file paths under traceeWorkdir
	// that existed BEFORE the trace started. Populated by runCmd's
	// pre-exec walk. Used by the stat-fallback in TraceOutputs to
	// distinguish (a) overwrites of pre-existing files (Source:
	// trace-pathhash-overwrite — content lost unless verifier has a
	// prior attestation) from (b) clean creations during the trace
	// (Source: trace-pathhash). The mtime check handles the
	// untouched-skip case; this set handles the overwrite tag.
	prePaths map[string]struct{}
	// prePathsIncomplete: the pre-walk stopped at maxPrePathEntries or
	// skipped a subtree it could not read, so a path missing from
	// prePaths may still have existed. Every stat-fallback product is
	// then tagged as an overwrite (prior state unknown), never as a
	// clean creation.
	prePathsIncomplete bool
	ignoreExitCode     bool
	requireZeroDrops   bool
	hardeningStrict    bool

	// prewalkSkipDirs lists directory base names to skip when
	// snapshotting pre-trace workspace state. Populated by
	// WithPrewalkSkipDirs from the operator's --prewalk-skip-dir
	// flags. Additive on top of the built-in default set.
	prewalkSkipDirs []string

	// prewalkIncludeDirs lists directory base names that must NOT
	// be skipped even if they appear in the built-in default set or
	// the user's --prewalk-skip-dir list. Populated by
	// WithPrewalkIncludeDirs from --prewalk-include-dir. The
	// include set is the most-specific override and wins over both
	// defaults and user-supplied skips.
	prewalkIncludeDirs []string

	// cacheMatcher classifies tracee-written paths as cache/temp
	// (excluded from products) vs user-facing outputs. Installed by
	// the product attestor at Attest time via SetCacheMatcher; nil
	// in walk-mode runs (where TraceOutputs isn't called).
	cacheMatcher *attestation.CachePathMatcher

	// ringbufDropOpenat / ringbufDropReadTap stash the BPF ringbuf
	// drop counters read at trace teardown. buildTraceSummary reads
	// these into Summary.Diagnostics when it builds the summary
	// AFTER trace() returns. Set unconditionally on the eBPF path;
	// zero on the ptrace path (no ringbuf).
	ringbufDropOpenat  uint64
	ringbufDropReadTap uint64
	ringbufDropsBy     map[string]uint64
	// execCmdlinesUnread / execCmdlinesTruncated: command lines the
	// kernel did not deliver whole at exec (#12594). poolHashesDeferred:
	// captured opens left to fanotify's digest instead of hashed again.
	// eBPF path only; zero on ptrace.
	execCmdlinesUnread uint64
	// ebpfNamesUnverified: file mutations the kernel did not name (#13623).
	ebpfNamesUnverified uint64
	ebpfUnnamedRmdirs   uint64
	ebpfMmapsUnnamed    uint64
	// unnamedMoves: destinations of renames and links the kernel did not
	// name (findUnnamedMoveProducts).
	unnamedMoves []unnamedMove
	// ebpfSendHookAttached: the security_socket_sendmsg probe attached (#14821).
	ebpfSendHookAttached bool
	// writtenFilesSeen: every required write-path hook attached
	// (ebpf.RequiredWriteHookPrograms), so Processes' writtenInodes are every
	// file the command wrote bytes to, less any changed only through a
	// channel whose hook is missing, which writeHooksMissing names (#15678).
	writtenFilesSeen bool
	// writeSpansComplete: every write-path hook attached, the channel hooks
	// (truncation, reflink, overlayfs) included, so every process's
	// writeSpans name every change the build made; only then does the trace
	// carry them (write_spans.go). traceOriginNs is CLOCK_MONOTONIC (the
	// eBPF clock) at the trace's start, the origin of the times it carries.
	writeSpansComplete bool
	traceOriginNs      uint64
	// closeWrites is the fanotify handler's close-write records
	// (close_writes.go).
	closeWrites []closeWriteRecord
	// productsBirthBound: of the last TraceOutputs' unproven products, those
	// bound by dev, ino and birth time alone (recordProductsUnproven counts
	// the ones the product attestor kept).
	productsBirthBound []string
	// productsDropped: the paths the last TraceOutputs left out of the
	// products although the command opened them for write and they changed
	// during the trace by their ctime (GapProductsDropped), sorted.
	productsDropped []string
	// productsUnproven: the products the last TraceOutputs admitted on their
	// times alone, sorted (recordProductsUnproven).
	productsUnproven []string
	// productsDeleted: the paths the last TraceOutputs left out because the
	// build wrote them and they were gone when it exported (dropDeleted),
	// sorted. productsDeletedObserved of them have a removal in the trace;
	// productsDeletedPreexisting existed before the command ran.
	productsDeleted            []string
	productsDeletedObserved    uint64
	productsDeletedPreexisting uint64
	// productsUnprovenReason: why each of productsUnproven is (one of the
	// unproven* reasons), for ProductsUnverifiedBy / ProductsUnprovenBy.
	productsUnprovenReason map[string]string
	// writtenFilesRecorded: the wrote events recordEBPFWrote kept.
	writtenFilesRecorded uint64
	// productsIdentityBound: the products the last TraceOutputs proved by the
	// identity of the written file alone (ProductsIdentityOnly).
	productsIdentityBound []string
	// productsGenSource: where the last TraceOutputs read each product's
	// generation (genSource*), for products a write reached by dev and ino
	// (ProductsGenerationSource).
	productsGenSource map[string]string
	// writeHooksMissing: the write-path hooks that did not attach; with a
	// required one among them, written files are judged by name.
	writeHooksMissing []string
	// writeHooksNotInKernel: the channel hooks not applicable on this kernel
	// (EBPFWriteHooksNotInKernel).
	writeHooksNotInKernel []string
	execCmdlinesTruncated uint64
	poolHashesDeferred    uint64
	eventsRejected        uint64
	execsRejected         uint64
	// eventsAdmittedUnproven, processesGroupOnly: events admitted on the
	// kernel's heuristics alone, and their processes (eventAdmission).
	eventsAdmittedUnproven uint64
	processesGroupOnly     uint64
	// admissionCapture: the eBPF consumer's admission report, read before
	// Close; nil on every other backend.
	admissionCapture *ebpf.AdmissionCapture
	probeMisses      ebpfProbeMisses
	// preemption: the kernel's preemption model, read from the eBPF consumer.
	preemption  *ebpf.TracingPreemption
	openWitness ebpfOpenWitness
	openHooks   []string
	// openCapture: the open capture the eBPF consumer used, read at
	// teardown (tracing_ebpf_linux.go); nil on every other backend.
	openCapture *OpenCaptureDiagnostics
	// writersCapture: the born ledger's health and verdicts, taken before
	// the programs detached (applyWriterVerdicts); nil on the ptrace path.
	writersCapture *WritersDiagnostics
	// procCapture: diagnostics.capture.proc (proc_targets.go); nil on the ptrace path.
	procCapture *ProcDiagnostics
	// unreadReleases: the opens the eBPF tracer saw released unread, kept
	// only when it observed every marking hook (markUnreadOpens); nil on
	// every other backend.
	unreadReleases map[unreadRelease]bool
	// readOrders: the tracer's read-order reports (read_order.go), kept only
	// while it observed every marking hook, as unreadReleases is.
	readOrders map[unreadRelease]readOrder
	// unreadUnobserved: why the eBPF tracer kept no unread reports (the
	// consumer's UnreadObserved reason); empty when it kept them.
	unreadUnobserved string

	// execImagesUnnamed: eBPF descriptor execs whose image had no kernel name.
	execImagesUnnamed uint64

	// fanotifySession holds the active fanotify integrity-gate
	// handler when CILOCK_FANOTIFY enables it. nil on the BPF-only
	// path. Started before c.Start(); stopped + merged at trace end.
	fanotifySession *fanotifySession
	// fanotifyDigestsMerged is the count of OpenedFiles entries
	// updated with fanotify-sourced digests. Surfaced in Diagnostics
	// so verifiers know how much of the attestation is
	// kernel-synchronous vs path-hash-based.
	fanotifyDigestsMerged uint64
	// fanotifyEventsHashed / fanotifyTimeouts / fanotifyQueueOverflows
	// / fanotifyDigestsCapHit surface per-trace fanotify operational
	// stats.
	fanotifyEventsHashed   uint64
	fanotifyTimeouts       uint64
	fanotifyQueueOverflows uint64
	fanotifyDigestsCapHit  uint64
	// fanotifyIgnoreMarksAdded / fanotifyIgnoreMarkErrors stash the
	// "hash once" optimization's inode-ignore-mark counters.
	fanotifyIgnoreMarksAdded                                              uint64
	fanotifyIgnoreMarkErrors                                              uint64
	fanotifyIgnoreMarksRemoved, fanotifyIgnoreMarkRemoveErrors            uint64
	fanotifyUnobservedRewriteWindows, fanotifySharedWritesWhileIgnored    uint64
	fanotifyReaderFailures, fanotifyKernelDenials, fanotifyInflightStalls uint64
	fanotifyPreStartEvents, fanotifyPreStartUndecided                     uint64
	fanotifyPreStartBuild                                                 uint64
	fanotifyPreStartWindowNanos, fanotifyCloseWritesNoFd                  uint64
	// closeWatch is the eBPF tracer's record of who closed each written
	// file, taken before the build starts and handed to the fanotify session
	// (nil under ptrace); fanotifyExited is what the session decided about
	// close-writes read after their closer exited.
	closeWatch                interface{ Close() }
	fanotifyExited            exitedCloserResult
	fanotifyPgidLeaderUnbound uint64
	// fanotifyLineage holds the handler's lineage counters (Stats.Lineage*):
	// admitted, rejected, disputed, undecided.
	fanotifyLineage [4]uint64
	// fanotifyOnlyDigests holds paths fanotify hashed that no
	// process recorded an open for. Surfaced at end-of-trace to
	// Summary.FanotifyOnlyDigests so no kernel-observed open is lost.
	fanotifyOnlyDigests map[string]string
	// fanotifyWriteOpenClaimed holds paths whose OpenedFiles entry was a
	// WRITE-open (nil-digest) that fanotify upgraded with an open-time
	// hash. That hash is NOT read-evidence, so TraceOutputs excludes
	// these from readPaths — otherwise a written product fanotify hashed
	// gets demoted to an "intermediate" and dropped from the product tree.
	fanotifyWriteOpenClaimed map[string]bool
	// fanotifyProductDigests holds path → SHA-256 of FINAL written content
	// captured at FAN_CLOSE_WRITE — authoritative product content the kernel
	// hashed at close, independent of the lossy eBPF write-tap. TraceOutputs
	// emits these as products with zero-drop content.
	fanotifyProductDigests map[string][32]byte
	// fanotifyUnresolvedProducts holds written paths whose close-write
	// digest no longer describes the file at harvest (a later write was not
	// hashed, or the file changed after its last hash). TraceOutputs emits
	// them WITHOUT a digest so the product attestor hashes the surviving
	// bytes, instead of signing an earlier version's digest (#12244).
	fanotifyUnresolvedProducts map[string]bool
	// fsVerityState holds opportunistic fs-verity sealing state.
	// Probed at trace start; per-product seal calls during finalize
	// consult Available to skip the ioctl on unsupported FS.
	fsVerityState *fsVerityState

	// partialReadFallbacks / fallbackHashFailures stash the dispatcher's
	// per-trace counters: how many openat events fell back to path-hash
	// because read-tap saw only a prefix, and how many of those
	// path-hashes themselves errored. Surface into Summary.Diagnostics
	// so an attestation alone tells you whether read-tap was effective.
	partialReadFallbacks uint64
	fallbackHashFailures uint64
	// hashSilentByDigest / hashSilentByDedup decompose fallbackHashFailures
	// into "we already had a clean digest for this path" vs "we already
	// recorded this gap." Together they tell verifiers whether the
	// failure count masks real holes or harmless retries.
	hashSilentByDigest uint64
	hashSilentByDedup  uint64
	// cacheReadsRecorded stashes the eBPF tracer's count of read opens of
	// paths the cache patterns name (Summary.Diagnostics.CacheReadsRecorded).
	cacheReadsRecorded uint64

	// resolvedCaptureMode records which capture-mode the framework
	// selected for this run ("trace", "walk", "ima"). Populated by
	// the framework at Attest time so buildTraceSummary can surface
	// it; otherwise blank.
	resolvedCaptureMode string

	// resolvedTraceBackend records the concrete tracing backend that
	// actually ran ("ebpf", "ptrace+seccomp"), captured at dispatch in
	// trace(). It is the HONEST source for Summary.TraceModeDetail — the
	// env var CILOCK_TRACE_MODE only reflects a user *request*, which is
	// empty in the common auto-select case, leaving a traced attestation
	// unable to say which backend produced it. Downstream hermeticity
	// derivation needs to know the backend (and that a trace actually ran),
	// so this is set from the resolved mode, not the request.
	resolvedTraceBackend string

	// overhead is the trace's account of its own cost, surfaced as
	// summary.diagnostics.overhead (overhead.go). bpfRunStats holds BPF
	// run-time stats on while the opt-in detail is collected.
	overhead       overheadClock
	bpfRunStats    io.Closer
	bpfRunStatsErr error
	bpfStatsWereOn bool

	// ptraceSyscallStopsLost is copied from the ptrace tracer after the
	// trace; surfaced as diagnostics.ptraceSyscallStopsLost.
	ptraceSyscallStopsLost uint64
	// ptracePathsResolvedAtEntry: diagnostics.ptracePathsResolvedAtEntry.
	ptracePathsResolvedAtEntry uint64
	// ptraceDescendantsKilled: diagnostics.ptraceDescendantsKilled.
	ptraceDescendantsKilled uint64
	// ptraceDescendantsUnconfirmed: diagnostics.ptraceDescendantsUnconfirmed.
	ptraceDescendantsUnconfirmed uint64
	// ebpfDescendantsKilled / ebpfDescendantsUnconfirmed:
	// diagnostics.ebpfDescendantsKilled / ebpfDescendantsUnconfirmed.
	ebpfDescendantsKilled, ebpfDescendantsUnconfirmed uint64

	// ptraceNameRaces and ptraceNamesUnproven are copied from the ptrace tracer
	// after the trace; surfaced as diagnostics.ptraceNameRaces / ...Unproven.
	ptraceNameRaces     uint64
	ptraceNamesUnproven uint64
	// ptraceLookupsLost is the ptrace tracer's count of stat, access, readlink
	// and getdents records it could not make (lookups.go).
	ptraceLookupsLost uint64
	// ptraceLookupsInheritedSeccomp: the root of the ptrace trace ran under a filter.
	ptraceLookupsInheritedSeccomp bool
	// ptraceLookupsObserved: the ptrace backend ran with lookup handlers on
	// this architecture, so coverage.lookups may claim probes and listings.
	ptraceLookupsObserved bool
	// ptraceIOUringDenied and ptraceIOUringUntraced: diagnostics of the same
	// names, from the ptrace tracer (EnvVarPtraceIOUring).
	ptraceIOUringDenied   uint64
	ptraceIOUringUntraced uint64
	// ptraceSeccomp: Diagnostics.PtraceSeccomp (EnvVarPtraceSeccomp).
	ptraceSeccomp string
	// ptraceOpenat2Refused: Diagnostics.PtraceOpenat2Refused (EnvVarPtraceOpenat2).
	ptraceOpenat2Refused uint64
	// ptraceOpenat2Unproven: Diagnostics.PtraceOpenat2Unproven.
	ptraceOpenat2Unproven uint64
	// ptraceFilesReceived: Diagnostics.PtraceFilesReceived.
	ptraceFilesReceived uint64
	// ptraceMemoryCrossProcess: Diagnostics.PtraceMemoryCrossProcess.
	ptraceMemoryCrossProcess uint64
	// ptraceClonesUntraced: diagnostics.ptraceClonesUntraced.
	ptraceClonesUntraced uint64
	// ptraceSetIDBrokered: diagnostics.ptraceSetIdBrokered.
	ptraceSetIDBrokered uint64
	// inheritedFiles is taken just before the build starts (inheritedFiles).
	inheritedFiles []string
	// inheritedSeeded: the inherited descriptors the tracer hashed as reads
	// at attach (seedInheritedReads); the read-only ones leave the
	// files-inherited gap.
	inheritedSeeded []inheritedRead

	// fanotifyOutcome records whether the fanotify gate ran and, if not,
	// why. Feeds summary.coverage.
	fanotifyOutcome fanotifyOutcome

	// darwinTraceDiag is stashed by the macOS sandbox-report tracer during
	// trace() and folded into the Summary afterwards. It cannot be written
	// to r.Summary directly because Summary is (re)built AFTER trace()
	// returns, which would clobber anything set here. Nil on other platforms.
	darwinTraceDiag *DarwinTraceDiagnostics

	// ebpfConsumer holds an open eBPF consumer when the eBPF tracing
	// path is active. Opened BEFORE the child process starts so
	// kprobes are attached when the child fires its first openat.
	// The trace path picks it up and closes it on completion.
	//
	// Typed as interface{} here to avoid pulling the ebpf submodule
	// into the public type surface; the linux build tags use the
	// real *ebpf.Consumer.
	ebpfConsumer ebpfConsumerIface

	// suspendBase is the system's suspended time sampled when the eBPF
	// consumer opened, before the child started: execRealtime refuses an exec
	// time converted after a suspend since then (exec_image_binding_linux.go).
	suspendBase suspendSample
}

// suspendSample is CLOCK_BOOTTIME minus CLOCK_MONOTONIC: how long the system
// has been suspended since boot. valid is false when a clock cannot be read
// (and on platforms that never sample it).
type suspendSample struct {
	ns    int64
	valid bool
}

// ebpfConsumerIface is the subset of *ebpf.Consumer that CommandRun
// needs to hold a reference to. Defined here so the windows/macOS
// builds don't have to import the ebpf submodule.
type ebpfConsumerIface interface {
	Close() error
	// RootGlobalTgid returns cilock's kernel-global tgid as recorded by the
	// BPF sentinel, for seeding the userspace watched-set's rootParent so
	// the trace is namespace-correct. 0 when unset (host-namespace path).
	RootGlobalTgid() uint32
	// PathIdentityHooks is the number of fentry/security_path_* hooks that
	// attached (4 is all of them); fewer means some file mutations have no
	// kernel identity, and are counted instead of recorded (#13423).
	PathIdentityHooks() int
}

// Schema describes the signed bytes: MarshalJSON emits the v0.2 wire shape
// (V02Predicate, _meta first), so that is what is described (v02Schema).
// Reflecting the internal CommandRun described a document the producer never
// emits: no _meta, and a non-omitempty cmd.
func (a *CommandRun) Schema() *jsonschema.Schema {
	return v02Schema()
}

func (rc *CommandRun) Attest(ctx *attestation.AttestationContext) error {
	if rc.traceFileContent && (!rc.enableTracing || runtime.GOOS != "darwin") {
		return fmt.Errorf("trace file content requires --trace on macOS")
	}
	// Snapshot the AttestationContext's workdir before any early
	// return so that downstream consumers (TraceOutputs's relative-
	// path resolution, the stat-fallback's pre-existence checks) have
	// a usable base path even when runCmd doesn't execute — e.g.
	// tests that synthesize a CommandRun with pre-populated Processes
	// and no Cmd, or callers that want to introspect a partial state.
	if rc.traceeWorkdir == "" {
		rc.traceeWorkdir = ctx.WorkingDir()
	}

	if len(rc.Cmd) == 0 {
		return attestation.ErrAttestor{
			Name:    rc.Name(),
			RunType: rc.RunType(),
			Reason:  "CommandRun attestation requires a command to run",
		}
	}

	// Capture script identity BEFORE running: wrapper scripts written to a
	// temp dir are commonly removed by the caller once the step finishes, and
	// a post-run capture would report every one of them as non-existent.
	//
	// SCOPE OF THE CLAIM. Scripts records the identity of the file the argv
	// NAMED, measured at capture time. It does not, and cannot here, assert
	// that those exact bytes are the bytes the kernel executed: the path can
	// be rewritten or the symlink re-pointed between this measurement and
	// exec. Binding the two would mean executing from a captured snapshot
	// (which changes the command's semantics) or taking the digest from
	// execution tracing of the opened inode.
	//
	// This is the measurement model the whole attestor family already uses,
	// not a gap introduced here: the material attestor walks the working
	// directory and publishes a path -> DigestSet map before the command
	// runs, with the same time-of-measurement property. For an in-workdir
	// script the digest published here matches material's pre-run entry for
	// the same path; what this field adds is WHICH of those files was the one
	// invoked. Consumers must read it as "the identity of the named script",
	// and a policy needing execution-bound bytes wants tracing, not this
	// field.
	//
	// The other half of the same limit: the operand grammar is chosen by the
	// basename of argv[0] alone. The program record (runCmd, recordProgram)
	// hashes the file argv[0] resolved to, but does not change which operand
	// is reported here. See resolveScriptOperands for the full statement of
	// what a ScriptRef does and does not assert.
	rc.Scripts = captureScriptRefs(ctx.Context(), rc.Cmd, rc.scriptWorkdir(ctx), rc.scriptCaptureMode())

	if rc.scriptGuard != nil {
		if err := rc.scriptGuard(rc.Scripts); err != nil {
			return fmt.Errorf("command not run: %w", err)
		}
	}

	// Read before the build, so a setting the trace changes (bpf_stats_enabled
	// under the overhead opt-in) is recorded as the build found it.
	if rc.enableTracing {
		rc.host = collectHost(osHostSource())
	}

	// The host record is written on every exit: a build that exits non-zero is
	// still a signed command-run (exitOutcome), and a verifier proving who the
	// build ran as needs _meta.host.tracee there as much as on a passing run.
	rc.resProbe = newResourceProbe()
	runErr := rc.runCmd(ctx)
	rc.resources = rc.resProbe.result(rc.waitState)
	if rc.host != nil {
		rc.host.Tracer = &V02HostTracer{Backend: rc.resolvedTraceBackend, Requested: traceModeRequested(), Reason: rc.traceBackendReason,
			Privilege: fileCapPrivilege()}
		rc.host.Tracee = rc.tracee
		if rc.traceeExecUnreadable != "" {
			if rc.host.Unreadable == nil {
				rc.host.Unreadable = map[string]string{}
			}
			rc.host.Unreadable["tracee.exec"] = rc.traceeExecUnreadable
		}
	}
	if runErr != nil {
		return runErr
	}

	// Now that the command has run, the trace can say which of those captured
	// files were actually opened, and with what bytes. Anything it cannot speak
	// to stays unverified — including everything on this path when runCmd
	// returned an error above, which is the safe direction.
	rc.bindScriptsToTrace()

	// Record the signer's anti-tamper state (read back from the kernel, never
	// asserted) so the non-forgeability evidence travels inside the signed
	// v0.2 predicate's _meta.keyGuard.
	rc.keyGuard = readHardening()

	// Whether the trace moves to a companion is decided in Finalize, on the
	// final trace, for a failed command too (see Finalize).
	return nil
}

func (rc *CommandRun) Data() *CommandRun {
	return rc
}

func (rc *CommandRun) Name() string {
	return Name
}

func (rc *CommandRun) Type() string {
	if rc.traceOut != nil {
		return SkeletonType
	}
	return Type
}

func (rc *CommandRun) RunType() attestation.RunType {
	return RunType
}

// commandRunWire is a method-less view of CommandRun used to (de)serialize the
// historical v0.1 wire shape via struct tags. Casting to it strips
// CommandRun's custom v0.2 MarshalJSON/UnmarshalJSON, so the legacy decoder and
// the v0.1-baseline tests can still round-trip the original inline format.
type commandRunWire CommandRun

// MarshalJSON emits the v0.2 predicate body: the interned, _meta-first wire
// shape (see v2_marshal.go), with the signer's anti-tamper state in
// _meta.keyGuard. This is what the producer publishes under command-run/v0.2.
func (rc *CommandRun) MarshalJSON() ([]byte, error) {
	if rc.traceOut != nil {
		return rc.traceOut.skeleton, nil
	}
	out, _, err := MarshalV02WithSections(rc.ToV02())
	if err != nil {
		return nil, fmt.Errorf("command-run v0.2 marshal: %w", err)
	}
	return out, nil
}

// UnmarshalJSON decodes a v0.2 predicate body and de-interns it back into this
// CommandRun, so verify-time consumers reading Data() (link, slsa, rego) see
// the same trace the producer recorded.
func (rc *CommandRun) UnmarshalJSON(data []byte) error {
	if err := keysOnce(data); err != nil {
		return fmt.Errorf("command-run v0.2 unmarshal: %w", err)
	}
	var p V02Predicate
	if err := json.Unmarshal(data, &p); err != nil {
		return fmt.Errorf("command-run v0.2 unmarshal: %w", err)
	}
	if err := processRefsOf(&p); err != nil {
		return fmt.Errorf("command-run v0.2 unmarshal: %w", err)
	}
	decoded := FromV02(&p)
	if decoded == nil {
		return fmt.Errorf("command-run v0.2 unmarshal: nil predicate")
	}
	rc.Cmd = decoded.Cmd
	rc.ExitCode = decoded.ExitCode
	rc.Stdout = decoded.Stdout
	rc.Stderr = decoded.Stderr
	rc.Summary = decoded.Summary
	rc.Processes = decoded.Processes
	rc.Scripts = decoded.Scripts
	rc.Program = decoded.Program
	rc.keyGuard = decoded.keyGuard
	rc.childEnv = decoded.childEnv
	rc.argvKept = decoded.argvKept
	rc.host = decoded.host
	rc.resources = decoded.resources
	return nil
}

// CanProvide implements attestation.CaptureProbe. Returns true when
// the command-run attestor INTENDS to provide trace data — tracing
// is enabled in the config. The actual data may not be available
// yet (this method is called by material attestor BEFORE the trace
// runs), but the intent is enough for capture-mode resolution.
//
// At call time TraceInputs/TraceOutputs returns whatever's actually
// captured — empty if the tracee crashed before producing records,
// or if this is called before command-run's Attest finishes. Material
// attestor accepts this contract: it short-circuits its walk and
// trusts the trace to populate later. If the trace fails entirely
// the materials map is empty by design (the "fail loudly" contract).
//
// IMA support arrives in a follow-up; for now CaptureIMA always
// returns false here even when an IMA log is available, until the
// IMA reader plugin is wired through this same probe interface.
func (rc *CommandRun) CanProvide(mode attestation.CaptureMode) bool {
	if mode != attestation.CaptureTrace {
		return false
	}
	if rc == nil {
		return false
	}
	return rc.enableTracing
}

// TraceObservesInputs implements attestation.TraceInputCoverage. The Linux
// backends record reads in OpenedFiles. The macOS backend records them as
// file-read-data events with collector-time digests (darwinReadInputs);
// before the run it answers for the session it will start, afterwards for
// what the run declared: false when read reports were unproven or lost, so
// the material attestor falls back to its pre-run walk.
func (rc *CommandRun) TraceObservesInputs() bool {
	if runtime.GOOS != "darwin" {
		return true
	}
	if rc.darwinTraceDiag == nil {
		return rc.enableTracing
	}
	return darwinReadInputsComplete(rc.darwinTraceDiag)
}

// TraceInputsNeedWalkFallback implements attestation.TraceInputFallback: on
// macOS, input coverage is settled only after the run.
func (rc *CommandRun) TraceInputsNeedWalkFallback() bool {
	return runtime.GOOS == "darwin"
}

// darwinReadInputsComplete reports whether a macOS run's read events can
// stand as its inputs: the read channel was proven, the read-loss monitor
// measured the whole run, and its heartbeats measured no channel loss (the
// two conditions of gap file-reads-lost). A process past the read-rate ceiling does not
// void them: it is a declared RISK (gap file-reads-rate-exceeded), and in
// the 20-project re-run it fired in 19 of 32 runs whose dependency-read sets
// matched Linux's to within 0.3% (1,437-1,441 vs 1,440 npm cache reads;
// 3,378 vs 3,378 maven), so treating it as loss threw away good inputs.
func darwinReadInputsComplete(d *DarwinTraceDiagnostics) bool {
	return d.FileReadsObserved && d.FileReadHeartbeatMonitor == "" && d.FileReadHeartbeatsLost == 0
}

// syscallFileReadData is the macOS backend's read event (opFileRead there).
const syscallFileReadData = "file-read-data"

// collectorOpenSource labels an input whose digest the macOS collector took
// when it opened the reported path after the report arrived: evidence of the
// bytes at that path then, not of the bytes the process consumed.
const collectorOpenSource = "collector-open"

// darwinReadInputs returns each digested read event's path and digest. A
// snapshot whose status is not a digest of a stable regular file is left out:
// the path was touched, the process records say so, but there is no content
// to commit to.
func (rc *CommandRun) darwinReadInputs() map[string][]map[string]string {
	if rc.darwinTraceDiag == nil || !darwinReadInputsComplete(rc.darwinTraceDiag) {
		return nil
	}
	out := map[string][]map[string]string{}
	for i := range rc.Processes {
		if rc.Processes[i].DescentUnproven {
			continue
		}
		for _, ev := range rc.Processes[i].SyscallEvents {
			snap := ev.FileAtCollectorOpen
			if ev.Syscall != syscallFileReadData || snap == nil || len(snap.Digest) == 0 ||
				(snap.Status != "digest-at-collector-open" && snap.Status != "captured-at-collector-open") {
				continue
			}
			d, err := snap.Digest.ToNameMap()
			if err != nil {
				continue
			}
			out[ev.Path] = appendDistinctDigest(out[ev.Path], d)
		}
	}
	return out
}

// TraceInputs implements attestation.CaptureProbe. Returns one entry
// per unique file path the tracee opened with read intent, keyed by
// absolute path. The digest comes from the read-tap streaming hash
// (or the path-hash fallback when the tracee did a partial read).
// Entries with nil digests are omitted — caller already knows the
// path was touched via the process records; materials should only
// list files the framework can attest with a content hash.
//
// When processes agree on a path's digest, that digest is the material.
// When they DISAGREE, the step read two contents of one path, and no single
// content describes what it consumed. The material is then a value no
// producer can match (conflictingReadsDigest), so artifactsFrom fails closed
// on that path (#13339). Keeping one of the digests let a swap between two
// reads pass whenever the surviving one was the clean one, and which survived
// depended on process order. Per-process digests stay in
// Processes[].OpenedFiles.
//
// TraceInputConflicts reports the same disputed paths with every content and
// the source section 11 of docs/design/planned/trace-material-read-conflicts.md
// gives them; the material attestor does not read it yet (#24999).
func (rc *CommandRun) TraceInputs() map[string]attestation.CaptureEntry {
	out, _ := rc.traceReads(false)
	return out
}

// TraceInputConflicts implements attestation.TraceInputConflicter: every path
// the step read with more than one content, with each distinct content once,
// sorted by its canonical form so process order cannot change the result. The
// source of every entry says whether the trace explains the conflict as the
// step's own writes (conflictSources) or not ("trace-readtap").
func (rc *CommandRun) TraceInputConflicts() map[string][]attestation.CaptureEntry {
	_, conflicts := rc.traceReads(true)
	return conflicts
}

// traceReads partitions the step's reads into paths read with one content
// (the materials) and paths read with several (the conflicts). The conflicts,
// whose classification walks every process's events, are built only when
// withConflicts asks for them.
func (rc *CommandRun) traceReads(withConflicts bool) (map[string]attestation.CaptureEntry, map[string][]attestation.CaptureEntry) {
	if rc == nil {
		return nil, nil
	}
	reads := make(map[string][]map[string]string, 1024)
	for i := range rc.Processes {
		if rc.Processes[i].DescentUnproven {
			continue // flagged, not evidence of the build's (see ProcessInfo.DescentUnproven)
		}
		kept := toolStateKeptPaths(&rc.Processes[i])
		for path, ds := range rc.Processes[i].OpenedFiles {
			if ds == nil {
				// Skip nil-digest entries: the path was opened but
				// the trace didn't capture content (write-only,
				// O_PATH, etc.). Material attestor needs digests.
				continue
			}
			if _, ok := kept[path]; ok {
				continue // an unhashed open of tool state, as eBPF records it (tool_state.go)
			}
			digest, err := ds.ToNameMap()
			if err != nil {
				continue
			}
			reads[path] = appendDistinctDigest(reads[path], digest)
		}
	}
	collector := rc.darwinReadInputs()
	for path, ds := range collector {
		for _, d := range ds {
			reads[path] = appendDistinctDigest(reads[path], d)
		}
	}
	out := make(map[string]attestation.CaptureEntry, len(reads))
	var conflicts map[string][]attestation.CaptureEntry
	var explained map[string]string
	if withConflicts {
		disputed := make(map[string]struct{})
		for path, ds := range reads {
			if len(ds) > 1 {
				disputed[path] = struct{}{}
			}
		}
		explained = conflictSources(rc.Processes, disputed)
	}
	for path, ds := range reads {
		src := "trace-readtap"
		if _, ok := collector[path]; ok {
			src = collectorOpenSource
		}
		if len(ds) == 1 {
			out[path] = attestation.CaptureEntry{Digest: ds[0], Source: src}
			continue
		}
		log.Warnf("command-run: %s was read with %d different contents in one step; its material matches none of them", path, len(ds))
		out[path] = attestation.CaptureEntry{Digest: conflictingReadsDigest(path, ds), Source: traceInputConflictSource}
		if !withConflicts {
			continue
		}
		if s, ok := explained[path]; ok && src != collectorOpenSource {
			// Only a disputed path is ever explained: a path read with one
			// content is a material whoever wrote it. A digest the macOS
			// collector took has no order or identity to explain it by.
			src = s
		}
		sorted := slices.Clone(ds)
		sort.Slice(sorted, func(i, j int) bool { return digestKey(sorted[i]) < digestKey(sorted[j]) })
		entries := make([]attestation.CaptureEntry, 0, len(sorted))
		for _, d := range sorted {
			entries = append(entries, attestation.CaptureEntry{Digest: d, Source: src})
		}
		if conflicts == nil {
			conflicts = make(map[string][]attestation.CaptureEntry)
		}
		conflicts[path] = entries
	}
	// A file fanotify hashed at open for the build's process group that no
	// process recorded is an open the tracer missed (#15636, #15637,
	// #16138). It is a material with fanotify's open-time digest, source
	// fanotify-open, and no process attribution: what fanotify observed,
	// with no verdict on why the file was opened. An exec image the kernel
	// opened to run a program is one too; the trace cannot tell that open
	// from a read of the same file, so it is not left out. A write open is
	// not one: the handler drops an open-time digest queued before the
	// path's last close-write (fanotify.Handler, written), so what is left
	// was opened after the last write. A path a process recorded keeps its
	// record.
	if rc.Summary != nil {
		for path, h := range rc.Summary.FanotifyOnlyDigests {
			if _, recorded := out[path]; recorded || h == "" {
				continue
			}
			out[path] = attestation.CaptureEntry{Digest: map[string]string{"sha256": h}, Source: traceInputFanotifySource}
		}
	}
	return out, conflicts
}

// traceInputFanotifySource marks a material known only from fanotify's
// open-time digest: no traced process recorded the open.
const traceInputFanotifySource = "fanotify-open"

// traceInputConflictSource marks a material that commits to several contents
// read from one path.
const traceInputConflictSource = "trace-readtap-conflict"

// appendDistinctDigest appends d unless an equal name map is already present.
func appendDistinctDigest(ds []map[string]string, d map[string]string) []map[string]string {
	key := digestKey(d)
	for _, have := range ds {
		if digestKey(have) == key {
			return ds
		}
	}
	return append(ds, d)
}

// digestKey is a name map's canonical form: sorted "name:value" lines.
func digestKey(d map[string]string) string {
	lines := make([]string, 0, len(d))
	for name, v := range d {
		lines = append(lines, name+":"+v)
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

// conflictingReadsDomain separates the conflict commitment from every other
// use of the hash it runs under.
const conflictingReadsDomain = "rookery/commandrun conflicting-reads v2\n"

// conflictingReadsPreimage is the canonical byte string the conflict material
// commits to: the path, then each distinct content read from it, sorted. Every
// field is length-prefixed, so no two different (path, reads) pairs encode to the
// same bytes. It is built only from what Processes[].OpenedFiles already
// records, so an auditor can recompute it.
func conflictingReadsPreimage(path string, ds []map[string]string) []byte {
	keys := make([]string, 0, len(ds))
	for _, d := range ds {
		keys = append(keys, digestKey(d))
	}
	sort.Strings(keys)
	b := append([]byte(nil), conflictingReadsDomain...)
	b = binary.AppendUvarint(b, uint64(len(path)))
	b = append(b, path...)
	b = binary.AppendUvarint(b, uint64(len(keys)))
	for _, k := range keys {
		b = binary.AppendUvarint(b, uint64(len(k)))
		b = append(b, k...)
	}
	return b
}

// conflictingReadsDigest is the material of a path the step read with several
// contents. It is SHA3-256 of conflictingReadsPreimage, written into the
// "sha256" slot so the material Merkle leaf (path + 32-byte sha256) can carry it.
//
// It must satisfy two things at once. Reproducible: a pure function of the
// recorded reads, so identical captures sign identically (a per-run random key
// broke this in review round 3 of #13354). And not forgeable: a producer chooses
// the bytes of its own output, so if this value were the SHA-256 of its preimage
// the producer would write the preimage and its ordinary sha256 would equal it
// (round 1; an HMAC under a public key is the same thing, its preimage being the
// two keyed blocks). The value is therefore taken from a different hash function
// than the one the slot names. To match it a producer needs a file whose SHA-256
// is this SHA3-256 output: a preimage search on a value unrelated to any SHA-256
// input it can write, or a cross-function collision across the free choice of
// both reads. Both cost what breaking SHA-256 costs.
//
// What it does not do is carry the verdict: artifactsFrom rejects the path
// because no producer digest equals it, not because the policy engine knows it is
// a conflict. The one pair that does compare equal is two steps that read the
// same path with the same set of contents.
func conflictingReadsDigest(path string, ds []map[string]string) map[string]string {
	sum := sha3.Sum256(conflictingReadsPreimage(path, ds))
	return map[string]string{"sha256": hex.EncodeToString(sum[:])}
}

// SetCacheMatcher installs a compiled cache classifier on the
// command-run attestor. Called by the product attestor (via
// ConfigureFromCtx) before invoking TraceOutputs / TraceCacheArtifacts
// so the classifier reflects the context's CachePatternOptions.
func (rc *CommandRun) SetCacheMatcher(m *attestation.CachePathMatcher) {
	if rc != nil {
		rc.cacheMatcher = m
	}
}

// Finalize implements attestation.Finalizer. Runs after every other
// attestor has completed — at that point the product attestor has
// installed the cache matcher on this CommandRun and the trace's
// per-process data is stable. We populate the Summary's classification
// counters (materials / intermediates / products / cacheArtifacts)
// so AI agents reading the summary block see the breakdown without
// loading per-attestation merkle trees.
//
// Tiny cost: O(N) over the captured paths once, where N is the total
// unique paths (a few × 10K on a Go build). Sub-millisecond.
func (rc *CommandRun) Finalize(ctx *attestation.AttestationContext) error {
	if rc == nil {
		return nil
	}
	// The split is decided again HERE, on the trace as finalized. Attest's
	// own decision is skipped when the wrapped command fails (it returns at
	// runCmd's error), and it predates what this pass writes to the summary,
	// so a split taken only there either never happened -- the kyverno probe
	// case: a failed `go get` left a 17.8 MiB inline trace the size limit
	// refused, so the failed build had no evidence at all -- or froze the
	// skeleton and companion without the diagnostics below.
	//
	// A split error is logged, not returned: a Finalize error fails the
	// attestor and the run (attestation/context.go, RunAttestors), yet a failed
	// split leaves the whole trace inline (traceOut stays
	// nil), so nothing is dropped -- the statement fits or the signing size
	// limit refuses it with a breakdown. TestFailedSplitKeepsTheWholeTraceInline.
	defer func() {
		if serr := rc.splitTraceIfLarge(); serr != nil {
			log.Errorf("command-run: %v", serr)
		}
	}()
	// Before the split above, so a split trace carries them too.
	rc.recordPycSources(ctx)
	if rc.Summary == nil {
		return nil
	}
	// Materials = unique paths from reads (deduped across processes).
	mats := rc.TraceInputs()
	inters := rc.TraceIntermediates()
	prods := rc.TraceOutputs()
	cache := rc.TraceCacheArtifacts()
	rc.Summary.Totals.Materials = len(mats)
	rc.Summary.Totals.Intermediates = len(inters)
	rc.Summary.Totals.Products = len(prods)
	rc.Summary.Totals.CacheArtifacts = len(cache)
	rc.recordProductCacheExclusions(ctx)
	rc.recordProductsUnproven(ctx)
	return nil
}

// completedProducts returns the product attestor's products, when one
// completed in this run without error.
func completedProducts(ctx *attestation.AttestationContext) (map[string]attestation.Product, bool) {
	if ctx == nil {
		return nil, false
	}
	for _, c := range ctx.CompletedAttestors() {
		p, ok := c.Attestor.(interface {
			Name() string
			Products() map[string]attestation.Product
		})
		if ok && c.Error == nil && p.Name() == "product" {
			return p.Products(), true
		}
	}
	return nil, false
}

// signedUnprovenProducts keeps the unproven candidates that are products:
// keyed as the product attestor keys them, absolute (trace mode) or relative
// to the working directory (walk mode). haveProducts false keeps them all.
func signedUnprovenProducts(unproven []string, products map[string]attestation.Product, haveProducts bool, workdir string) []string {
	if !haveProducts {
		return unproven
	}
	var out []string
	for _, p := range unproven {
		abs := p
		if workdir != "" && !filepath.IsAbs(abs) {
			abs = filepath.Join(workdir, abs)
		}
		_, inAbs := products[abs]
		_, inRaw := products[p]
		inRel := false
		if workdir != "" {
			if rel, err := filepath.Rel(workdir, abs); err == nil {
				_, inRel = products[rel]
			}
		}
		if inAbs || inRaw || inRel {
			out = append(out, p)
		}
	}
	return out
}

// Why a product is named unproven (TraceDiagnostics.ProductsUnverifiedBy),
// in the order they are tried: the first that applies is the reason.
const (
	unprovenNotOpened          = "not-opened"
	unprovenNotWritten         = "not-written"
	unprovenNoGeneration       = "no-generation"
	unprovenGenerationMismatch = "generation-mismatch"
	unprovenSurvivorOnly       = "survivor-only"
	unprovenDigestMismatch     = "digest-mismatch"
	unprovenNoDigest           = "no-digest"
)

// maxProductsUnprovenPaths bounds the names kept in the diagnostics; the
// count beside them is not bounded.
const maxProductsUnprovenPaths = 32

// recordProductsUnproven puts TraceOutputs' unproven files into the
// diagnostics and derives coverage again from them, so the gap they make is
// in the coverage a verifier recomputes. Only the candidates the product
// attestor kept count: a file it dropped (a GOCACHE entry it classified as
// cache, an excluded glob) is not a signed product, so whether the run wrote
// it says nothing about the products (H10). With no product attestor in the
// run every candidate counts, as before.
func (rc *CommandRun) recordProductsUnproven(ctx *attestation.AttestationContext) {
	products, ok := completedProducts(ctx)
	rc.recordProductsUnprovenFrom(products, ok)
}

// recordProductsUnprovenFrom is recordProductsUnproven over a product set
// already read; ok false means no product attestor completed.
func (rc *CommandRun) recordProductsUnprovenFrom(products map[string]attestation.Product, ok bool) {
	d := &rc.Summary.Diagnostics
	unproven := signedUnprovenProducts(rc.productsUnproven, products, ok, rc.traceeWorkdir)
	n := uint64(len(unproven))
	paths := append([]string(nil), unproven[:min(len(unproven), maxProductsUnprovenPaths)]...)
	var by map[string]uint64
	for _, p := range unproven {
		if by == nil {
			by = make(map[string]uint64)
		}
		by[rc.productsUnprovenReason[p]]++
	}
	if rc.resolvedTraceBackend == TraceBackendEBPF {
		d.ProductsUnverified, d.ProductsUnverifiedPaths, d.ProductsUnverifiedBy = n, paths, by
	} else {
		d.ProductsUnproven, d.ProductsUnprovenPaths, d.ProductsUnprovenBy = n, paths, by
	}
	d.ProductsBirthBound = uint64(len(signedUnprovenProducts(rc.productsBirthBound, products, ok, rc.traceeWorkdir)))
	d.ProductsDropped = uint64(len(rc.productsDropped))
	d.ProductsDroppedPaths = append([]string(nil), rc.productsDropped[:min(len(rc.productsDropped), maxProductsUnprovenPaths)]...)
	d.ProductsDeletedBeforeEnd = uint64(len(rc.productsDeleted))
	d.ProductsDeletedObserved = rc.productsDeletedObserved
	d.ProductsDeletedPreexisting = rc.productsDeletedPreexisting
	d.ProductsDeletedPaths = append([]string(nil), rc.productsDeleted[:min(len(rc.productsDeleted), maxProductsUnprovenPaths)]...)
	d.ProductsIdentityOnly = uint64(len(signedUnprovenProducts(rc.productsIdentityBound, products, ok, rc.traceeWorkdir)))
	d.ProductsGenerationSource = nil
	sourced := make([]string, 0, len(rc.productsGenSource))
	for p := range rc.productsGenSource {
		sourced = append(sourced, p)
	}
	for _, p := range signedUnprovenProducts(sourced, products, ok, rc.traceeWorkdir) {
		if d.ProductsGenerationSource == nil {
			d.ProductsGenerationSource = make(map[string]uint64)
		}
		d.ProductsGenerationSource[rc.productsGenSource[p]]++
	}
	if rc.Summary.Coverage != nil && (n+d.ProductsBirthBound+d.ProductsIdentityOnly+d.ProductsDropped > 0 || d.ProductsAllExcludedAsCache) {
		rc.Summary.Coverage = deriveTraceCoverage(traceCoverageInput{
			Backend:     rc.resolvedTraceBackend,
			Diagnostics: rc.Summary.Diagnostics,
			Fanotify:    rc.fanotifyOutcome,
		})
	}
}

// recordProductCacheExclusions copies the product attestor's "removed
// as cache" counters into Diagnostics. Found by interface rather than
// type: the product package imports this one, so the reverse import
// would be a cycle.
func (rc *CommandRun) recordProductCacheExclusions(ctx *attestation.AttestationContext) {
	for _, completed := range ctx.CompletedAttestors() {
		p, ok := completed.Attestor.(interface {
			CacheExcludedProducts() (int, map[string]int)
		})
		if !ok {
			continue
		}
		n, byPattern := p.CacheExcludedProducts()
		if n == 0 {
			return
		}
		rc.Summary.Diagnostics.ProductsExcludedAsCache = uint64(n)
		if all, ok := completed.Attestor.(interface{ CacheRemovedEveryProduct() bool }); ok {
			rc.Summary.Diagnostics.ProductsAllExcludedAsCache = all.CacheRemovedEveryProduct()
		}
		rc.Summary.Diagnostics.ProductsExcludedByPattern = make(map[string]uint64, len(byPattern))
		for pattern, count := range byPattern {
			rc.Summary.Diagnostics.ProductsExcludedByPattern[pattern] = uint64(count)
		}
		return
	}
}

// TraceOutputs implements attestation.CaptureProbe. Returns ONE entry
// per file path the tracee wrote and then NEVER read back. The map is
// the unfiltered write set — cache/temp classification is the
// product attestor's job (and lives in product.Attest's precedence
// table). Returning everything here lets the operator's
// --attestor-product-include-glob rescue paths a default cache pattern
// would otherwise drop.
//
// Files the tracee wrote AND later read are intermediates (e.g.,
// Go's _pkg_.a build cache entries that compile workers produce and
// the linker consumes); those flow into TraceInputs() instead, since
// semantically they're inputs the linker stage consumed.
//
// Callers that want the cache-only bucket (for inventory) use
// TraceCacheArtifacts(); both methods now see the same superset of
// writes, and downstream classification picks the bucket per the
// product-attestor precedence rules.
//
// Path-hashing happens here lazily: outputs aren't streamed during the
// trace (the tracee owns those bytes and writes them; the read-tap
// only sees content for files the tracee READ). At this point the
// tracee has exited, files are stable on disk, and a path-hash is
// race-free.
// unnamedMove is where a rename or link the kernel could not name put its
// object, as the fentry/security_path_* hook read it off the kernel's dentries
// (ebpf.PathIdent): the destination directory's inode, the last component,
// and the object's inode. None of it is a path, so none of it is recorded as
// one; it only says where to look at export.
type unnamedMove struct {
	dirDev, dirIno uint64
	name           string
	objDev, objIno uint64
}

// unnamedMoveProduct is a product findUnnamedMoveProducts found: counted when
// the file there is one the trace saw written (proven by identity), otherwise
// bound by birth time alone and unproven for why.
type unnamedMoveProduct struct {
	entry   attestation.CaptureEntry
	counted bool
	why     string
}

// findUnnamedMoveProducts resolves each unnamed move against the directories
// the trace names: every ancestor of a written path, and the workdir. A
// directory whose dev and ino are the move's destination, joined with its one
// component, is opened and asked who it is (openProductAt); it is admitted
// only if it is the move's object and the trace saw that file written. This
// runs after the build exited, like the survivor walk, and the name is
// whatever the file is at now: the proof is the file's identity, never the
// name. A name that is not a single component, a directory the trace never
// named, a file already in out, or any other file is left out, and the move
// stays a path-name-unproven gap either way.
func (rc *CommandRun) findUnnamedMoveProducts(writePaths map[string]bool, base string, out map[string]attestation.CaptureEntry, written writeEvidence) map[string]unnamedMoveProduct {
	if len(rc.unnamedMoves) == 0 {
		return nil
	}
	dirs := unnamedMoveDirs(writePaths, base)
	found := make(map[string]unnamedMoveProduct)
	for _, m := range rc.unnamedMoves {
		if m.name == "" || m.name == "." || m.name == ".." || strings.ContainsRune(m.name, '/') {
			continue
		}
		dir, ok := dirs[fileID{dev: m.dirDev, ino: m.dirIno}]
		if !ok {
			continue
		}
		p := filepath.Join(dir, m.name)
		if _, seen := out[p]; seen {
			continue
		}
		if _, seen := found[p]; seen {
			continue
		}
		if e, ok := unnamedMoveProductAt(p, m, written); ok {
			found[p] = e
		}
	}
	return found
}

// unnamedMoveDirs maps the identity of every directory the trace names (each
// ancestor of a written path, and the workdir) to its path, stat'd now. Two
// names for one directory (a bind mount reached by two paths, a symlinked
// parent) map to the lexically first, never to whichever a map iteration
// reached first: the name lands in signed evidence, so it must not vary
// between runs over the same trace.
func unnamedMoveDirs(writePaths map[string]bool, base string) map[fileID]string {
	seen := make(map[string]bool)
	addDir := func(d string) {
		for ; d != "" && !seen[d]; d = filepath.Dir(d) {
			seen[d] = true
		}
	}
	if base != "" {
		addDir(recordedPath(base))
	}
	for p := range writePaths {
		if filepath.IsAbs(p) {
			addDir(filepath.Dir(p))
		}
	}
	names := make([]string, 0, len(seen))
	for d := range seen {
		names = append(names, d)
	}
	sort.Strings(names)
	dirs := make(map[fileID]string, len(names))
	for _, d := range names {
		info, err := os.Stat(osPath(d))
		if err != nil || !info.IsDir() {
			continue
		}
		if id, ok := fileIDOf(info); ok {
			if _, dup := dirs[id]; !dup {
				dirs[id] = d
			}
		}
	}
	return dirs
}

// unnamedMoveProductAt opens p and admits it only if it is the move's object,
// a regular file, and one the trace saw written (counted) or, where the
// filesystem keeps no generation, bound to a written file by birth time.
func unnamedMoveProductAt(p string, m unnamedMove, written writeEvidence) (unnamedMoveProduct, bool) {
	prod, opened := openProductAt(p, written)
	if !opened {
		return unnamedMoveProduct{}, false
	}
	defer prod.close()
	id, ok := fileIDOf(prod.info)
	if !ok || id.dev != m.objDev || id.ino != m.objIno || !prod.info.Mode().IsRegular() {
		return unnamedMoveProduct{}, false
	}
	e := unnamedMoveProduct{counted: prod.counted}
	source := "trace-write-identity"
	if !e.counted {
		if !written.birthBoundAt(p, prod.info) {
			return unnamedMoveProduct{}, false
		}
		e.why = written.unprovenReason(prod, true)
		source = "trace-mtime-survivor"
	}
	d := prod.digest()
	if d == nil {
		return unnamedMoveProduct{}, false
	}
	e.entry = attestation.CaptureEntry{Digest: d, Source: source, DigestKind: attestation.DigestKindExitHash}
	return e, true
}

func (rc *CommandRun) TraceOutputs() map[string]attestation.CaptureEntry {
	if rc == nil {
		return nil
	}
	// Collect every path the tracee actually CONSUMED content from.
	// OpenedFiles is a superset — it includes O_WRONLY/O_CREAT opens
	// recorded with nil digests for inventory purposes. Those aren't
	// "reads" semantically; the tracee opened them to write. Filter
	// to entries that have a real digest, which proves content was
	// read (or path-hashed) for this path.
	readPaths := make(map[string]bool, 4096)
	for i := range rc.Processes {
		if rc.Processes[i].DescentUnproven {
			continue // flagged, not evidence of the build's (see ProcessInfo.DescentUnproven)
		}
		for path, ds := range rc.Processes[i].OpenedFiles {
			if path == "" || ds == nil {
				continue
			}
			// A digest that came from fanotify upgrading a WRITE-open is
			// NOT read-evidence (fanotify hashes every open, including the
			// build's output files; for an O_CREAT output it's the empty
			// pre-write content). Counting it as a read would demote the
			// written product to an "intermediate" and drop it from the
			// product tree — the empty-product-tree failure on GitHub's
			// Azure runner when fanotify is on and the eBPF write-tap
			// fails. Genuine reads still appear via their BPF read-tap
			// digest (not in fanotifyWriteOpenClaimed).
			if rc.fanotifyWriteOpenClaimed[path] {
				continue
			}
			readPaths[path] = true
		}
	}

	// Atomic-rename builds (Go, Cargo, GCC -o) write to an absolute
	// temp path then RENAME(2) to a relative target (e.g. "bin/gh"
	// when the tracee's cwd is the workspace). The kernel records
	// the rename target as-given — relative. Resolve against the
	// tracee's working dir (snapshotted in runCmd) so verifier-side
	// paths are absolute. Falls back to current cilock cwd if the
	// tracee was created outside runCmd (unit tests, library use).
	base := rc.traceeWorkdir
	if base == "" {
		if cwd, err := os.Getwd(); err == nil {
			base = cwd
		}
	}
	// Recorded paths are sanitized, so the base they join is too; the walk
	// below reads the raw base from the filesystem.
	recordedBase := recordedPath(base)
	resolvePath := func(p string) string {
		if p == "" || filepath.IsAbs(p) || recordedBase == "" {
			return p
		}
		return filepath.Join(recordedBase, p)
	}

	// Build a global "path → bytes-as-written digest" map from every
	// process's WrittenDigests. The kernel write-tap streams the SHA
	// over each write at the moment bytes leave the tracee, so this
	// digest is race-free against post-build deletes, renames, and
	// cwd changes — UNLIKE post-hoc os.Stat + pathHashIfExists.
	//
	// WrittenDigests holds one digest per path per process and nothing
	// that orders two processes' writes to the same path, so when two
	// processes disagree no digest from this map may stand for the path
	// (#12497): the product then binds to the bytes that survive, via the
	// path-hash fallback below. Agreeing digests are kept. A disagreement
	// is final, so a later rename carry cannot reinstate one side of it.
	claims := newWriteTapClaims(len(rc.Processes) * 8)
	writePaths := make(map[string]bool, 256)
	// countedWrites are the paths some process wrote bytes to by name. A
	// name is not a file: the file written may have been renamed away and
	// another put there since. So a count by name proves nothing about the
	// file at the path at exit; only the written file's identity does
	// (writeEvidence.counted). Like the attempts below it widens the mtime
	// floor by the coarse clock's lag, as before #15802. A write recorded
	// with 0 bytes (an open for write, a link or rename destination) is not
	// even that.
	countedWrites := make(map[string]bool, 64)
	// attemptedWrites are paths with evidence that a write may have happened
	// and no count of one: a write permission the kernel granted, a writable
	// shared mapping. They widen the mtime floor by the coarse clock's lag,
	// as before, and prove nothing: a file admitted on them is unproven.
	attemptedWrites := make(map[string]bool, 64)
	for i := range rc.Processes {
		if rc.Processes[i].DescentUnproven {
			continue // flagged, not evidence of the build's (see ProcessInfo.DescentUnproven)
		}
		for path, ds := range rc.Processes[i].WrittenDigests {
			if path == "" {
				continue
			}
			p := resolvePath(path)
			claims.add(p, ds)
			writePaths[p] = true
		}
		fo := rc.Processes[i].FileOps
		if fo == nil {
			continue
		}
		for _, w := range fo.Writes {
			if w.Path != "" {
				p := resolvePath(w.Path)
				writePaths[p] = true
				if w.Bytes > 0 {
					countedWrites[p] = true
				}
			}
		}
	}
	// A path a traced task asked the kernel for write permission on
	// (copy_file_range, sendfile, splice, writev: no byte-counted event) is
	// an attempt, not a write: the permission check runs before the write,
	// and one that then failed or wrote nothing leaves the same record.
	for i := range rc.Processes {
		if rc.Processes[i].DescentUnproven {
			continue // flagged, not evidence of the build's (see ProcessInfo.DescentUnproven)
		}
		for _, path := range rc.Processes[i].permittedWrites {
			if p := resolvePath(path); writePaths[p] {
				attemptedWrites[p] = true
			}
		}
	}
	// A shared file mapping of a path the command opened for write is
	// evidence the bytes may have changed: a store through the mapping is no
	// write(2), so no probe counts it, yet the kernel allows a writable shared
	// mapping only on a file opened for writing (and an mprotect upgrade of a
	// PROT_NONE one the same). It is an attempt: a mapping that never stored
	// leaves the same record, so it widens the floor by one coarse tick and
	// proves nothing.
	for i := range rc.Processes {
		if rc.Processes[i].DescentUnproven {
			continue // flagged, not evidence of the build's (see ProcessInfo.DescentUnproven)
		}
		for _, ev := range rc.Processes[i].SyscallEvents {
			if ev.Syscall != "mmap" || ev.Path == "" || len(ev.Args) < 3 || ev.Args[2]&mapSharedFlag == 0 {
				continue
			}
			if p := resolvePath(ev.Path); writePaths[p] {
				attemptedWrites[p] = true
			}
		}
	}
	// Renames: the destination is a write path (the build produced it),
	// but no digest travels across a rename. The trace does not order a
	// rename against the writes to its source, or against other renames,
	// in a way that survives every process order, so the write-tap digest
	// of the source cannot be shown to describe the bytes the rename
	// moved. The destination is marked disputed: whatever it claimed from
	// its own write may describe bytes the rename replaced, and the
	// path-hash fallback below binds the product to the bytes that
	// survive. The cost is the kernel-rooted digest on renamed outputs
	// (write temp, rename into place), which come back as trace-pathhash.
	for i := range rc.Processes {
		if rc.Processes[i].DescentUnproven {
			continue // flagged, not evidence of the build's (see ProcessInfo.DescentUnproven)
		}
		fo := rc.Processes[i].FileOps
		if fo == nil {
			continue
		}
		for _, r := range fo.Renames {
			if r.NewPath == "" {
				continue
			}
			newP := resolvePath(r.NewPath)
			writePaths[newP] = true
			claims.dispute(newP)
		}
	}
	// A rename moves the inode and leaves its mtime alone, so a file that was
	// written under one name and renamed into place carries the mtime of that
	// write. The write is recorded under the old name, and the records name
	// paths, not files: reasoning from a rename to the write behind it breaks
	// on every reuse of a name (mv a b; write a; ...). So the question asked
	// at export is about the file: was the inode now at this path written?
	written := newWriteEvidence(rc.Processes)
	if !rc.writtenFilesSeen {
		// Where the tracer reports files, names count for nothing, the
		// attempts recorded by name included (the mapped files still widen).
		for p := range countedWrites {
			attemptedWrites[p] = true
		}
		written.attempted = attemptedWrites
	}
	writtenDigests := claims.digests()

	out := make(map[string]attestation.CaptureEntry, len(writePaths))
	// unproven: products admitted on their times alone (mtime and ctime in
	// the trace) with no write the trace saw. Named and counted under
	// GapProductsUnproven so a policy can tell them from proven ones.
	unproven := make(map[string]bool)
	// reason: why each unproven product is (the unproven* constants). The
	// first reason recorded for a path stands.
	reason := make(map[string]string)
	markUnproven := func(p, why string) {
		unproven[p] = true
		if _, ok := reason[p]; !ok {
			reason[p] = why
		}
	}
	// identityBound: products proven by the identity of the file at the
	// path alone (counted): nothing in the trace excludes a writer outside it
	// that reached the same inode after the build's last write
	// (GapProductsOutsiderUnguarded).
	identityBound := make(map[string]bool)
	// birthBound: of those, the files bound to a written file by dev, ino
	// and birth time alone (GapProductsBirthBound).
	birthBound := make(map[string]bool)
	// dropped: write paths left out although their ctime is in the trace
	// (changedSinceCoarseStart): named under GapProductsDropped.
	dropped := make(map[string]bool)
	for p := range writePaths {
		// Written and read in this step: an intermediate, which the material
		// inventory already lists with the content it read. If the file
		// survives the step it is ALSO what the step left behind, and the next
		// step's artifactsFrom compares against that, so it is a product with
		// its final bytes (#13386: `git clone` reads .git/config between its
		// writes, so the clone signed only a mid-clone digest and a later step
		// reading the final file failed "mismatched digests"). The survivor
		// walk below already treats read files this way, but it skips .git and
		// never leaves the workdir. One that is gone at exit stays out.
		if readPaths[p] && !rc.writtenInWindowAndSurvives(p, written) {
			if info, err := os.Stat(osPath(p)); err == nil && rc.changedSinceCoarseStart(info) {
				dropped[p] = true
			}
			continue
		}
		if readPaths[p] {
			if info, err := os.Stat(osPath(p)); err == nil && !written.counted(p, info) {
				prod, ok := openProductAt(p, written)
				markUnproven(p, written.unprovenReason(prod, ok))
				prod.close()
				if written.birthBoundAt(p, info) {
					birthBound[p] = true
				}
			}
		}
		// Cache classification deliberately does NOT happen here.
		// Returning the unfiltered write set lets the product attestor
		// apply user-facing precedence (--attestor-product-include-glob
		// can rescue a path the cache pattern would otherwise drop).
		// commandrun.TraceCacheArtifacts() applies the cache matcher
		// for callers that specifically want the cache-only bucket.
		// (Fixes blind Linux UX test Bug 1: silent empty product set
		// when build output lands under /tmp/**.)

		// Primary path: in-kernel write-tap digest. Race-free.
		if ds, ok := writtenDigests[p]; ok {
			if dm, err := ds.ToNameMap(); err == nil && dm != nil {
				out[p] = attestation.CaptureEntry{
					Digest:     dm,
					Source:     "trace-write-tap",
					DigestKind: attestation.DigestKindWriteTap,
				}
				continue
			}
		}

		// Fallback: the trace observed a write but no write-tap digest
		// (kernel buffer overflow, syscall pattern we don't tap like
		// mmap+msync, or the write-tap simply didn't run). Stat +
		// pathhash for forensic completeness; produces witness-only
		// entries when the file is gone.
		// One open decides whether the file is the one the trace saw
		// written and supplies the bytes hashed (openProductAt). A path
		// that cannot be opened that way (a symlink, say) is stat'd and
		// hashed by name, and proves nothing.
		prod, opened := openProductAt(p, written)
		var info os.FileInfo
		if opened {
			info = prod.info
		} else {
			fi, statErr := os.Stat(osPath(p))
			if statErr != nil {
				// Gone: nothing here was checked. The product attestor
				// never hashes what reappears at the name later
				// (trace-write-gone); it lists the path only where
				// removed files are asked for, with no digest.
				out[p] = attestation.CaptureEntry{
					Digest: nil,
					Source: "trace-write-gone",
				}
				continue
			}
			info = fi
		}
		if !info.Mode().IsRegular() {
			prod.close()
			continue
		}
		// Pre-existence + overwrite detection. Without this, a file
		// that was already on disk before the trace started and was
		// never touched would silently get hashed and emitted as a
		// product — wrong. mtime is the cheapest reliable signal:
		// every write path (sys_write, mmap+msync, writev,
		// copy_file_range, rename) updates mtime. Compare against
		// the snapshot captured in runCmd just before exec.
		// A file the trace saw written is a product whatever its mtime:
		// cp -p, tar x and MSBuild's Copy keep their source's. Proven
		// (counted) where the identity names the incarnation (generation);
		// bound by birth time alone (birthBound) where the filesystem keeps
		// no generation, which admits it the same way but proves nothing.
		// One the trace did not see written is admitted on its times alone.
		// Everything not counted is named unproven.
		counted := opened && prod.counted
		weak := !counted && written.birthBoundAt(p, info)
		admit := counted || weak
		if !changedInWindow(info, admit, rc.writeFloor(admit || written.attemptedAt(p, info))) {
			// Pre-existing AND untouched during the trace. Skip:
			// it's not a product, regardless of what the trace
			// thought it saw. Don't emit a witness-only entry —
			// that would still surface this file in the attestation.
			// One whose ctime is in the trace is named instead.
			if rc.changedSinceCoarseStart(info) {
				dropped[p] = true
			}
			prod.close()
			continue
		}
		var digest map[string]string
		// Why it is unproven, if it is, read from the descriptor before
		// it closes.
		why := unprovenNotOpened
		if opened {
			digest = prod.digest()
			if !counted || digest == nil {
				why = written.unprovenReason(prod, true)
			}
			prod.close()
		} else {
			if beforeProductHash != nil {
				beforeProductHash(p)
			}
			digest = pathHashIfExists(p, []cryptoutil.DigestValue{{Hash: crypto.SHA256}})
		}
		if !counted || digest == nil {
			markUnproven(p, why)
		} else {
			identityBound[p] = true
		}
		if weak {
			birthBound[p] = true
		}
		if digest == nil {
			out[p] = attestation.CaptureEntry{
				Digest: nil,
				Source: "trace-write-only",
			}
			continue
		}
		// Source tag: distinguish overwrite of pre-existing content
		// from clean creation. Verifiers can use this to spot
		// supply-chain swaps (attacker pre-stages a file, build
		// overwrites it but the trace can't tell what was there
		// before). For overwrites we only know the POST-write
		// digest; pre-content is lost unless the verifier has it
		// from a prior attestation.
		out[p] = attestation.CaptureEntry{
			Digest:     digest,
			Source:     rc.pathhashSource(p),
			DigestKind: attestation.DigestKindExitHash,
		}
	}

	// Survivor walk: a regular file under the tracee's workspace that looks
	// changed during the trace (mtime and ctime in it) is a product even with
	// no write event for it: GitHub's Azure 6.17 kernel dropped entire eBPF
	// write events (syft's SBOM output), and a build server outside the trace
	// writes with no event at all. It is not proof: `touch -d 2030 input`, or
	// a chmod plus utimensat, gives an input the build never wrote a fresh
	// ctime and any mtime. So each one is named (diagnostics.productsUnproven,
	// GapProductsUnproven), and a policy that wants only products the trace
	// saw written can refuse them. Digest comes from the write-tap when it
	// was captured; otherwise nil and the product attestor hashes the
	// surviving file.
	//
	// A file the walk finds may still be one the kernel saw written, under a
	// name no event used: written as out/d1/f and then its directory renamed
	// to d2, or renamed, linked or linkat'd into place by a call whose name
	// the kernel did not resolve (path-name-unproven). Identity does not
	// depend on the name, so each one is opened and asked (openProductAt):
	// the file the trace saw written is proven at whatever name it has, its
	// bytes hashed through the descriptor that was checked
	// (trace-write-identity), and unguarded against an outside writer like
	// any product proven by identity. Everything else is unproven as before.
	if base != "" && !rc.traceStartTime.IsZero() {
		_ = filepath.Walk(base, func(raw string, info os.FileInfo, walkErr error) error {
			path := recordedPath(raw) // the walk reads raw names; out is keyed by recorded ones
			if walkErr != nil {
				return nil //nolint:nilerr // best-effort; a stat error on one entry must not abort product capture
			}
			if info.IsDir() {
				// Never descend into VCS metadata — it's never a product
				// and is expensive to walk.
				if info.Name() == ".git" {
					return filepath.SkipDir
				}
				return nil
			}
			if !info.Mode().IsRegular() {
				return nil
			}
			if _, seen := out[path]; seen {
				return nil
			}
			if !changedInWindow(info, false, rc.traceStartTime) {
				return nil
			}
			prod, opened := openProductAt(path, written)
			if opened && prod.counted {
				if d := prod.digest(); d != nil {
					prod.close()
					out[path] = attestation.CaptureEntry{Digest: d, Source: "trace-write-identity", DigestKind: attestation.DigestKindExitHash}
					identityBound[path] = true
					return nil
				}
			}
			why := written.unprovenReason(prod, opened)
			prod.close()
			if why == unprovenNotWritten {
				// No write reached this file and no record names the path:
				// the times are all there is.
				why = unprovenSurvivorOnly
			}
			var dm map[string]string
			var kind attestation.DigestKind
			if ds, ok := writtenDigests[path]; ok {
				if m, e := ds.ToNameMap(); e == nil && m != nil {
					dm, kind = m, attestation.DigestKindWriteTap
				}
			}
			out[path] = attestation.CaptureEntry{Digest: dm, Source: "trace-mtime-survivor", DigestKind: kind}
			markUnproven(path, why)
			return nil
		})
	}

	// A rename or link the kernel could not name moved a file to a
	// destination the survivor walk may never reach: outside the workdir
	// (`python -m build --outdir /w/out` renames the wheel out of a temp
	// directory under /w/out). The hook read that destination's directory
	// inode and last component, so look there for the file the build wrote.
	for p, e := range rc.findUnnamedMoveProducts(writePaths, base, out, written) {
		out[p] = e.entry
		switch {
		case e.counted:
			identityBound[p] = true
		default:
			markUnproven(p, e.why)
			birthBound[p] = true
		}
	}

	// FAN_CLOSE_WRITE products: the kernel hashed each written file's FINAL
	// content at close. This is authoritative, zero-drop product content
	// (modulo fanotify queue overflow, which is counted) captured WITHOUT
	// the lossy eBPF write-tap — so it overrides any prior entry (write-tap
	// digest, witness-only nil, or survivor-walk placeholder) for the path.
	for path, raw := range rc.fanotifyProductDigests {
		out[path] = attestation.CaptureEntry{
			Digest:     map[string]string{"sha256": fmt.Sprintf("%x", raw[:])},
			Source:     "fanotify-close-write",
			DigestKind: attestation.DigestKindClose,
		}
	}
	// A written file whose close-write digest went stale carries NO digest,
	// overriding the write-tap and survivor entries too: the product attestor
	// then hashes the bytes that survive, so the claim binds to the file as
	// it is at the end, never to an intermediate version.
	for path := range rc.fanotifyUnresolvedProducts {
		out[path] = attestation.CaptureEntry{Digest: nil, Source: "fanotify-close-write-unresolved"}
	}

	// FAN_CLOSE_WRITE fires on the close of any descriptor opened for
	// writing, whether or not a byte was written through it, so its digest
	// is of the final content but its event proves no write: a close-write
	// product with no write the trace saw is unproven like any other.
	// Proof binds to bytes read through the descriptor whose identity was
	// checked: a close-write digest is proven only where that file hashes
	// to it, and an unresolved one is hashed here, through that descriptor,
	// rather than by name later in the product attestor.
	for path, raw := range rc.fanotifyProductDigests {
		prod, ok := openProductAt(path, written)
		if !ok || !prod.counted {
			markUnproven(path, written.unprovenReason(prod, ok))
		} else if d := prod.digest(); d == nil {
			markUnproven(path, unprovenNoDigest)
		} else if d["sha256"] != fmt.Sprintf("%x", raw[:]) {
			markUnproven(path, unprovenDigestMismatch)
		} else {
			identityBound[path] = true
		}
		prod.close()
	}
	for path := range rc.fanotifyUnresolvedProducts {
		prod, ok := openProductAt(path, written)
		if ok && prod.counted {
			if d := prod.digest(); d != nil {
				// The trace export's own read: exit-hash, though the nil
				// entry above it shares this Source.
				out[path] = attestation.CaptureEntry{Digest: d, Source: "fanotify-close-write-unresolved", DigestKind: attestation.DigestKindExitHash}
				identityBound[path] = true
				prod.close()
				continue
			}
		}
		markUnproven(path, written.unprovenReason(prod, ok))
		prod.close()
	}
	// A path gone at export is not an output, whatever source named it (a
	// write-tap digest, a close-write digest, a rename destination). Dropped
	// before the unproven accounting below, so none of that names it.
	rc.dropDeleted(out, resolvePath)
	rc.productsUnproven = rc.productsUnproven[:0]
	rc.productsUnprovenReason = make(map[string]string)
	rc.productsIdentityBound = rc.productsIdentityBound[:0]
	rc.productsBirthBound = rc.productsBirthBound[:0]
	rc.productsGenSource = make(map[string]string)
	for path := range out {
		if src, ok := written.sources[path]; ok {
			rc.productsGenSource[path] = src
		}
		if identityBound[path] && !unproven[path] {
			rc.productsIdentityBound = append(rc.productsIdentityBound, path)
		}
		if unproven[path] {
			rc.productsUnproven = append(rc.productsUnproven, path)
			rc.productsUnprovenReason[path] = reason[path]
			if birthBound[path] {
				rc.productsBirthBound = append(rc.productsBirthBound, path)
			}
		}
	}
	sort.Strings(rc.productsUnproven)
	rc.productsDropped = rc.productsDropped[:0]
	for p := range dropped {
		// A cache or temp path is never a user-facing product
		// (TraceCacheArtifacts), so leaving it out drops nothing.
		if rc.cacheMatcher != nil && rc.cacheMatcher.Matches(p) {
			continue
		}
		if _, admitted := out[p]; !admitted {
			rc.productsDropped = append(rc.productsDropped, p)
		}
	}
	sort.Strings(rc.productsDropped)
	return out
}

// changedSinceCoarseStart reports whether a file, statted as info, has a
// ctime at or after the coarse reading taken beside the start (the fine start
// where there is none): the kernel changed it, data or metadata, within the
// trace or within the tick before the fine start that a coarse ctime cannot
// tell from it. TraceOutputs names a write path it leaves out on this
// (GapProductsDropped). Where the platform reports no ctime it is false.
func (rc *CommandRun) changedSinceCoarseStart(info os.FileInfo) bool {
	floor := rc.writeFloor(true)
	if floor.IsZero() || !info.Mode().IsRegular() {
		return false
	}
	id, ok := identityFromInfo(info)
	return ok && !time.Unix(id.ctimeSec, id.ctimeNsec).Before(floor)
}

// writtenInWindowAndSurvives reports whether p is a regular file at exit that
// changed during the trace (changedInWindow): written as the trace saw, or
// with mtime and ctime both in it.
func (rc *CommandRun) writtenInWindowAndSurvives(p string, written writeEvidence) bool {
	info, err := os.Stat(osPath(p))
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	admit := written.counted(p, info) || written.birthBoundAt(p, info)
	return changedInWindow(info, admit, rc.writeFloor(admit || written.attemptedAt(p, info)))
}

// changedInWindow reports whether a file, statted as info, changed at or
// after floor. mtime is the build's to set (utimensat: cp -p, tar x, MSBuild's
// Copy and .NET's File.Copy all give a copy its source's mtime), so it never
// decides alone:
//
//   - ctime is set by the kernel on every change, and user space cannot set
//     it. Where the platform reports it, a file whose ctime is before floor
//     has not changed since, whatever its mtime says (one set ahead before the
//     trace, by the harness or anyone else, admits nothing).
//   - counted is a write the trace saw the kernel make to this file (bytes
//     written, a truncation, a creation). It admits the file with any mtime.
//   - Otherwise the mtime must also be at or after floor. Even then the file
//     only looks changed: a ctime moves on a chmod, a link or a utimensat
//     too, which change no content, so TraceOutputs names such a product as
//     unproven.
//
// Where ctime is not reported (Windows' stat), counted decides, and mtime
// decides the rest.
func changedInWindow(info os.FileInfo, counted bool, floor time.Time) bool {
	if floor.IsZero() {
		return true
	}
	if id, ok := identityFromInfo(info); ok && time.Unix(id.ctimeSec, id.ctimeNsec).Before(floor) {
		return false
	}
	return counted || !info.ModTime().Before(floor)
}

// birthBoundAt reports whether the file at p, which stats as info, is a file
// the trace saw written as far as dev, ino and the birth time ptrace read
// can tell, on a filesystem that keeps no inode generation: admitted as
// written, never proof (counted).
func (w writeEvidence) birthBoundAt(p string, info os.FileInfo) bool {
	id, ok := fileIDOf(info)
	if !ok {
		return false
	}
	if _, hit := w.inodes[id]; !hit || !w.bornAsWritten(p, id) || readInodeGeneration == nil {
		return false
	}
	got, err := readInodeGeneration(p)
	return errors.Is(err, errNoGeneration) && got.dev == id.dev && got.ino == id.ino
}

// bornAsWritten reports whether the file at p, whose dev and ino are id's,
// has a birth time some write of that inode recorded. A file whose birth time
// cannot be read, or is another, is a reuse of the number by a file nobody
// wrote.
func (w writeEvidence) bornAsWritten(p string, id fileID) bool {
	bs := w.births[id]
	if len(bs) == 0 || readFileBirth == nil {
		return false
	}
	b, ok := readFileBirth(p)
	if !ok {
		return false
	}
	_, hit := bs[b]
	return hit
}

// beforeProductHash, when set (tests), runs between TraceOutputs' identity
// check of a product and its hash.
var beforeProductHash func(path string)

// openIdentity opens the file at a path once, read-only, without following a
// symlink or blocking on a FIFO. Set where written files are recorded by
// identity (Linux); elsewhere nil, and nothing is proven.
var openIdentity func(path string) (*os.File, error)

// readFileGeneration reports the fileID of an open file, generation
// included, and where the generation came from, or errNoGeneration with dev
// and ino where nothing gives one. Set with openIdentity.
var readFileGeneration func(f *os.File) (generation, error)

// Where a product's generation came from (TraceDiagnostics.ProductsGenerationSource).
const (
	genSourceIoctl  = "ioctl"  // FS_IOC_GETVERSION
	genSourceHandle = "handle" // the filesystem's file handle (tmpfs)
	genSourceNone   = "none"   // no generation from either
)

// generation is what readFileGeneration read of an open file: its st_dev,
// st_ino and generation, and where the generation came from.
type generation struct {
	id     fileID
	source string
}

// openProduct is one open of a product's path: what TraceOutputs reads about
// the file (its fstat, whether the trace saw it written) and the bytes it
// hashes all come from the same descriptor, so a file renamed over the path
// after the check cannot carry the written file's proof with its own digest.
type openProduct struct {
	path    string
	f       *os.File
	info    os.FileInfo
	counted bool
}

// openProductAt opens p (openIdentity) and checks the open file against the
// files the trace saw written. ok is false where p cannot be opened that way
// (gone, a symlink, unreadable, or no opener on this platform): then nothing
// about p is proven.
func openProductAt(p string, written writeEvidence) (*openProduct, bool) {
	if openIdentity == nil {
		return nil, false
	}
	f, err := openIdentity(p)
	if err != nil {
		return nil, false
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, false
	}
	return &openProduct{path: p, f: f, info: info, counted: info.Mode().IsRegular() && written.countedFile(f, info)}, true
}

// digest hashes the open file (SHA-256), or nil if it cannot be read.
func (o *openProduct) digest() map[string]string {
	if o == nil {
		return nil
	}
	if beforeProductHash != nil {
		beforeProductHash(o.path)
	}
	if _, err := o.f.Seek(0, io.SeekStart); err != nil {
		return nil
	}
	ds, err := cryptoutil.CalculateDigestSetFromOpenFileInfo(o.f, o.info, o.path, []cryptoutil.DigestValue{{Hash: crypto.SHA256}})
	if err != nil {
		return nil
	}
	m, err := ds.ToNameMap()
	if err != nil {
		return nil
	}
	return m
}

func (o *openProduct) close() {
	if o != nil {
		_ = o.f.Close()
	}
}

// readFileBirth reads the birth time of the file at a path. Set where a
// tracer records birth times of written files (Linux); elsewhere nil.
var readFileBirth func(path string) (time.Time, bool)

// readInodeGeneration opens the file at a path and reports its fileID,
// generation included. Set only where a tracer records written files (Linux eBPF);
// elsewhere it is nil and no file was recorded to compare with.
var readInodeGeneration func(path string) (fileID, error)

// errNoGeneration is readInodeGeneration's answer for a filesystem that keeps
// no generation it will report.
var errNoGeneration = errors.New("filesystem reports no inode generation")

// fileID names a file by st_dev, st_ino and i_generation.
type fileID struct {
	dev, ino uint64
	gen      uint32
}

// fileIDOf is the fileID of a stat result, in the encoding the eBPF tracer
// reports for an open (ebpf.OpenatEvent.Dev and Ino). It reports false where
// the platform gives a stat no inode.
func fileIDOf(info os.FileInfo) (fileID, bool) {
	id, ok := identityFromInfo(info)
	if !ok || id.ino == 0 {
		return fileID{}, false
	}
	return fileID{dev: id.dev, ino: id.ino}, true
}

// writeEvidence is what the trace shows the command wrote bytes to. The
// records name paths, and a name is not a file: write a; mv a b; ln x a leaves
// a write recorded on a while a holds x and the written file sits at b. And a
// write record says a write was asked for, not that bytes moved: a zero-length
// or failed write, an fd dup2'd over since its open, a permission check that
// came to nothing all leave records. So where the tracer reports, from the
// return of every write path, the file the kernel wrote (fexit on vfs_write,
// vfs_writev, vfs_copy_file_range, do_splice_direct, do_splice,
// vfs_fallocate, vfs_clone_file_range: dev, ino,
// generation), only those files count, at whatever name they have at exit,
// and no name speaks for anything. A file mapped shared and writable is an
// attempt (mapped): it widens the mtime floor and counts as no write.
// Without every one of those hooks (ptrace, a kernel missing one) the names
// are all the evidence there is, and the attestation lists the missing hooks.
//
// Identity decides among the paths the trace names (a write path, a rename or
// link destination, a close-write) and the files the survivor walk finds in
// the workspace with times in the trace; nothing else is searched for a file
// whose inode matches. An inode number an unlink freed can be handed to a new file;
// the generation tells them apart where the filesystem reports one, and where
// it reports none, whatever holds the reused number was created during the
// run, so its mtime is not before the start.
type writeEvidence struct {
	attempted map[string]bool                   // writes by name, and writes that may have happened: they widen the floor, and prove nothing; nil when files decide
	files     map[fileID]struct{}               // written files, generation included
	inodes    map[fileID]struct{}               // the same, generation zeroed
	mapped    map[fileID]struct{}               // files mapped shared and writable, generation zeroed: an attempt
	births    map[fileID]map[time.Time]struct{} // birth times of written files, generation zeroed, where known
	// sources: where openProductAt read each product's generation
	// (genSource*), by product path.
	sources map[string]string
}

// attemptedAt reports whether the trace has an attempt at a write to p,
// which stats as info: by name, as a file mapped shared and writable, or as a
// written dev and ino with nothing to name the incarnation (slotOnly).
func (w writeEvidence) attemptedAt(p string, info os.FileInfo) bool {
	if w.attempted[p] {
		return true
	}
	id, ok := fileIDOf(info)
	if !ok {
		return false
	}
	_, mapped := w.mapped[id]
	return mapped || w.slotOnly(p, id)
}

// slotOnly reports whether a written file's dev and ino match the file at p
// with nothing to tell whether it is the same incarnation: no birth time
// recorded for it, and a filesystem that reports no generation. A known
// generation or birth time that differs is another file, not an attempt.
func (w writeEvidence) slotOnly(p string, id fileID) bool {
	if _, hit := w.inodes[id]; !hit || len(w.births[id]) > 0 {
		return false
	}
	if readInodeGeneration == nil {
		return true
	}
	got, err := readInodeGeneration(p)
	return errors.Is(err, errNoGeneration) && got.dev == id.dev && got.ino == id.ino
}

// newWriteEvidence gathers the files the processes wrote and mapped. The
// paths written by name are not evidence of a write to the file at the path
// at exit; TraceOutputs files them as attempts.
func newWriteEvidence(procs []ProcessInfo) writeEvidence {
	w := writeEvidence{files: make(map[fileID]struct{}), inodes: make(map[fileID]struct{}), mapped: make(map[fileID]struct{}),
		births: make(map[fileID]map[time.Time]struct{}), sources: make(map[string]string)}
	for i := range procs {
		for id, bs := range procs[i].writtenBirths {
			id.gen = 0
			if w.births[id] == nil {
				w.births[id] = make(map[time.Time]struct{})
			}
			for b := range bs {
				w.births[id][b] = struct{}{}
			}
		}
		for id := range procs[i].writtenInodes {
			w.files[id] = struct{}{}
			id.gen = 0
			w.inodes[id] = struct{}{}
		}
		for id := range procs[i].mappedInodes {
			id.gen = 0
			w.mapped[id] = struct{}{}
		}
	}
	return w
}

// counted reports whether p, which stats as info, was written: whether it is
// a file the tracer saw bytes reach (eBPF's write hooks, ptrace's descriptor
// pinned across the write) or one an O_CREAT|O_EXCL open made. A name counts
// for nothing here (attemptedAt). Dev and ino name a slot that the next file
// made after an unlink can reuse, so the match must also name the
// incarnation, and only the inode generation does: a birth time comes from
// the coarse clock and repeats within a tick (birthBoundAt). Anything that
// leaves the file at p unidentified (no inode in info, a file that could not
// be opened to read its generation, one that is not the file info
// described, or a filesystem that reports no generation) is not a match.
func (w writeEvidence) counted(p string, info os.FileInfo) bool {
	if info == nil {
		return false
	}
	id, ok := fileIDOf(info)
	if !ok {
		return false
	}
	if _, hit := w.inodes[id]; !hit || openIdentity == nil {
		return false
	}
	// With no generation, dev, ino and even a birth time (coarse clock) do
	// not tell the written file from another made in its inode number after
	// it was freed: birthBoundAt, never proof.
	f, err := openIdentity(p)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	return w.countedFile(f, info)
}

// unprovenReason names why the product open as prod (ok false: it could not
// be opened as itself) is not proven: the first of the unproven* reasons
// that applies, read from the descriptor as countedFile reads it. A counted
// one is unproven only for want of a digest.
func (w writeEvidence) unprovenReason(prod *openProduct, ok bool) string {
	if !ok || prod == nil || !prod.info.Mode().IsRegular() {
		return unprovenNotOpened
	}
	if prod.counted {
		return unprovenNoDigest
	}
	id, has := fileIDOf(prod.info)
	if !has {
		return unprovenNotOpened
	}
	if _, hit := w.inodes[id]; !hit {
		return unprovenNotWritten
	}
	if readFileGeneration == nil {
		return unprovenNoGeneration
	}
	switch _, err := readFileGeneration(prod.f); {
	case errors.Is(err, errNoGeneration):
		return unprovenNoGeneration
	case err != nil:
		return unprovenNotOpened
	}
	return unprovenGenerationMismatch
}

// countedFile is counted for an open file, which fstats as info: the
// identity and generation are read from that descriptor, never by name.
func (w writeEvidence) countedFile(f *os.File, info os.FileInfo) bool {
	id, ok := fileIDOf(info)
	if !ok {
		return false
	}
	if _, hit := w.inodes[id]; !hit || readFileGeneration == nil {
		return false
	}
	got, err := readFileGeneration(f)
	if got.source != "" && w.sources != nil {
		w.sources[f.Name()] = got.source
	}
	if err != nil || got.id.dev != id.dev || got.id.ino != id.ino {
		return false
	}
	_, hit := w.files[got.id]
	return hit
}

// mapSharedFlag is MAP_SHARED in an mmap event's flags argument (also set in
// MAP_SHARED_VALIDATE). Linux's value, which is the only place the tracer
// reports an mmap from.
const mapSharedFlag = 0x1

// writeFloor is the instant before which a file's mtime says it was not
// written during the trace. It is the start itself, except for a path the
// command wrote bytes to (counted): there it is the coarse reading taken
// beside the start, since an mtime comes from the coarse clock and lags the
// fine one by up to a tick (#15639). A completed write is evidence the file
// changed, so the lag cannot make an untouched file a product. Nothing else
// gets the wider floor: not the survivor walk, which has no record of the
// command touching the file, and not a write recorded with 0 bytes (an open
// for write, a link or rename destination), which a lock file or a database
// the command only read also leaves behind. A file the harness wrote a moment
// before the start must not become a product because the command opened it.
func (rc *CommandRun) writeFloor(counted bool) time.Time {
	if counted && !rc.traceStartCoarse.IsZero() && rc.traceStartCoarse.Before(rc.traceStartTime) {
		return rc.traceStartCoarse
	}
	return rc.traceStartTime
}

// TraceCacheArtifacts returns the files the tracee wrote into
// well-known cache or temp paths (matched by the installed
// CachePathMatcher). Semantically these are build-internal storage,
// not user-facing products. Surfaced separately so downstream
// auditors can inventory them without conflating them with products.
//
// Excludes intermediates (write+read), so a path lands in these buckets:
//   - read-only path     → material
//   - written+read path  → intermediate (within materials), and also a
//     product (TraceOutputs) when it survives the step (#13386)
//   - written + matches  → cache artifact (this method)
//   - written, not read,
//     no cache match     → product (TraceOutputs)
func (rc *CommandRun) TraceCacheArtifacts() map[string]attestation.CaptureEntry {
	if rc == nil || rc.cacheMatcher == nil {
		return nil
	}
	readPaths := make(map[string]bool, 4096)
	for i := range rc.Processes {
		if rc.Processes[i].DescentUnproven {
			continue // flagged, not evidence of the build's (see ProcessInfo.DescentUnproven)
		}
		for path, ds := range rc.Processes[i].OpenedFiles {
			if path == "" || ds == nil {
				continue
			}
			// A digest that came from fanotify upgrading a WRITE-open is
			// NOT read-evidence (fanotify hashes every open, including the
			// build's output files; for an O_CREAT output it's the empty
			// pre-write content). Counting it as a read would demote the
			// written product to an "intermediate" and drop it from the
			// product tree — the empty-product-tree failure on GitHub's
			// Azure runner when fanotify is on and the eBPF write-tap
			// fails. Genuine reads still appear via their BPF read-tap
			// digest (not in fanotifyWriteOpenClaimed).
			if rc.fanotifyWriteOpenClaimed[path] {
				continue
			}
			readPaths[path] = true
		}
	}
	out := make(map[string]attestation.CaptureEntry, 256)
	add := func(path string) {
		if path == "" || readPaths[path] {
			return
		}
		if !rc.cacheMatcher.Matches(path) {
			return
		}
		if _, dup := out[path]; dup {
			return
		}
		digest := pathHashIfExists(path, []cryptoutil.DigestValue{{Hash: crypto.SHA256}})
		var kind attestation.DigestKind
		if digest != nil {
			kind = attestation.DigestKindExitHash
		}
		out[path] = attestation.CaptureEntry{
			Digest:     digest,
			Source:     "trace-pathhash",
			DigestKind: kind,
		}
	}
	for i := range rc.Processes {
		if rc.Processes[i].DescentUnproven {
			continue // flagged, not evidence of the build's (see ProcessInfo.DescentUnproven)
		}
		fo := rc.Processes[i].FileOps
		if fo == nil {
			continue
		}
		for _, w := range fo.Writes {
			add(w.Path)
		}
		for _, r := range fo.Renames {
			add(r.NewPath)
		}
	}
	return out
}

// TraceIntermediates returns the files the tracee wrote AND read —
// build-cache entries, compile worker outputs the linker consumes,
// generated source code that gets compiled in the same run, etc.
// Semantically these are *intermediate materials*: produced and
// consumed within the same build. They're already covered by
// TraceInputs (as reads); this method exists so callers can
// explicitly surface the "produced-then-consumed" subset for
// auditing or for a separate intermediate/v0.1 attestation type.
func (rc *CommandRun) TraceIntermediates() map[string]attestation.CaptureEntry {
	if rc == nil {
		return nil
	}
	readPaths := make(map[string]bool, 4096)
	for i := range rc.Processes {
		if rc.Processes[i].DescentUnproven {
			continue // flagged, not evidence of the build's (see ProcessInfo.DescentUnproven)
		}
		for path, ds := range rc.Processes[i].OpenedFiles {
			if path == "" || ds == nil {
				continue
			}
			// A digest that came from fanotify upgrading a WRITE-open is
			// NOT read-evidence (fanotify hashes every open, including the
			// build's output files; for an O_CREAT output it's the empty
			// pre-write content). Counting it as a read would demote the
			// written product to an "intermediate" and drop it from the
			// product tree — the empty-product-tree failure on GitHub's
			// Azure runner when fanotify is on and the eBPF write-tap
			// fails. Genuine reads still appear via their BPF read-tap
			// digest (not in fanotifyWriteOpenClaimed).
			if rc.fanotifyWriteOpenClaimed[path] {
				continue
			}
			readPaths[path] = true
		}
	}

	out := make(map[string]attestation.CaptureEntry, 256)
	for i := range rc.Processes {
		if rc.Processes[i].DescentUnproven {
			continue // flagged, not evidence of the build's (see ProcessInfo.DescentUnproven)
		}
		fo := rc.Processes[i].FileOps
		if fo == nil {
			continue
		}
		add := func(path string) {
			if path == "" || !readPaths[path] {
				return
			}
			if _, dup := out[path]; dup {
				return
			}
			// Prefer the read-tap digest already in OpenedFiles —
			// it's what the linker actually consumed. Fall back to
			// path-hash if read-tap captured nil (partial read).
			for j := range rc.Processes {
				if ds, ok := rc.Processes[j].OpenedFiles[path]; ok && ds != nil {
					if nm, err := ds.ToNameMap(); err == nil {
						out[path] = attestation.CaptureEntry{
							Digest: nm,
							Source: "trace-readtap",
						}
						return
					}
				}
			}
			digest := pathHashIfExists(path, []cryptoutil.DigestValue{{Hash: crypto.SHA256}})
			out[path] = attestation.CaptureEntry{
				Digest: digest,
				Source: "trace-pathhash",
			}
		}
		for _, w := range fo.Writes {
			add(w.Path)
		}
		for _, r := range fo.Renames {
			add(r.NewPath)
		}
	}
	return out
}

// annotateDigestSources walks all SyscallEvents in the trace's
// processes and tags each one's DigestSource based on what's known
// about how its Path's digest was captured. Runs ONCE post-trace
// so the per-event source is correct without per-event bookkeeping
// during the hot path.
//
// fanotifyOnlyDigests is the set of paths fanotify hashed but no
// process opened — used to disambiguate the "fanotify-on-time"
// label from the openat-time path-hash case.
func annotateDigestSources(processes []ProcessInfo, fanotifyAvailable bool, fanotifyOnly map[string]string) {
	if !fanotifyAvailable && len(fanotifyOnly) == 0 {
		// No fanotify ran; every digest is BPF-sourced.
		for i := range processes {
			for j := range processes[i].SyscallEvents {
				ev := &processes[i].SyscallEvents[j]
				if ev.Path == "" {
					continue
				}
				if _, has := processes[i].OpenedFiles[ev.Path]; has {
					ev.DigestSource = "openat-path-hash"
				}
			}
		}
		return
	}
	for i := range processes {
		for j := range processes[i].SyscallEvents {
			ev := &processes[i].SyscallEvents[j]
			if ev.Path == "" {
				continue
			}
			_, hasOpened := processes[i].OpenedFiles[ev.Path]
			_, hasFanOnly := fanotifyOnly[ev.Path]
			switch {
			case hasOpened && fanotifyAvailable:
				// Fanotify was active; mergeFanotifyDigests overwrote
				// OpenedFiles[Path] with the kernel-synchronous hash.
				ev.DigestSource = "fanotify-open-time"
			case hasOpened:
				// BPF-only path captured this.
				ev.DigestSource = "openat-path-hash"
			case hasFanOnly:
				// Fanotify caught it but BPF didn't — verifier should
				// look in Summary.FanotifyOnlyDigests.
				ev.DigestSource = "fanotify-only"
			default:
				// No digest available. Common for mmap-read where the
				// tracee opened a file that fanotify wasn't watching
				// (off-mount), or zero-copy syscalls.
				ev.DigestSource = ""
			}
		}
	}
}

// buildTraceSummary produces the AI-agent / operator scannable view
// of a finished trace. Computed in a single pass over Processes.
// Cost is O(N) over the captured opens + file-ops, which is tiny
// compared to the trace itself.
func buildTraceSummary(processes []ProcessInfo, duration time.Duration) *TraceSummary {
	s := &TraceSummary{
		DurationNs: duration.Nanoseconds(),
	}

	pathOpens := make(map[string]int, 4096)
	uniquePaths := make(map[string]bool, 4096)
	interesting := make(map[string]bool, 16)

	for i := range processes {
		p := &processes[i]
		s.Totals.Processes++

		for path := range p.OpenedFiles {
			if path == "" {
				continue // defensive: shouldn't happen, but skip if it does
			}
			uniquePaths[path] = true
			pathOpens[path]++
			s.Totals.Reads++
			if isInterestingPath(path) {
				interesting[path] = true
			}
		}

		if p.FileOps != nil {
			s.Totals.Writes += len(p.FileOps.Writes)
			s.Totals.Renames += len(p.FileOps.Renames)
			s.Totals.Deletes += len(p.FileOps.Deletes)
		}

		if p.Program != "" {
			s.Totals.Execs++
		}
		if p.Network != nil {
			s.Totals.NetEvents++
		}

		for _, ev := range p.SyscallEvents {
			if !isSecuritySensitiveSyscall(ev.Syscall) {
				continue // TOCTOU markers etc. aren't security signals
			}
			if s.Outliers.SuspiciousOps == nil {
				s.Outliers.SuspiciousOps = make(map[string]int, 8)
			}
			s.Outliers.SuspiciousOps[ev.Syscall]++
		}
	}
	s.Totals.UniquePaths = len(uniquePaths)

	// Most-opened path: pick the highest count.
	var mostPath string
	var mostCount int
	for path, count := range pathOpens {
		if count > mostCount {
			mostCount = count
			mostPath = path
		}
	}
	if mostCount > 1 {
		s.Outliers.MostOpened = &TraceFileRef{Path: mostPath, Count: mostCount}
	}

	// InterestingPaths: sort + cap at 32 entries so an agent can
	// scan them quickly.
	if len(interesting) > 0 {
		paths := make([]string, 0, len(interesting))
		for p := range interesting {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		if len(paths) > 32 {
			paths = paths[:32]
		}
		s.InterestingPaths = paths
	}

	return s
}

// isSecuritySensitiveSyscall identifies syscalls that, on their own,
// warrant an agent's attention regardless of count. Excludes
// high-frequency normal ops (dup2 fires constantly during shell
// pipelines and isn't itself a red flag) and operational markers
// the trace records into SyscallEvents (TOCTOU-suspect openats are
// data-quality signals, not security ones).
func isSecuritySensitiveSyscall(name string) bool {
	switch name {
	case "ptrace", "mount", "memfd_create", "prctl",
		"setsid", "setns", "init_module", "finit_module",
		"clone", "clone3", "mprotect", "kexec_load":
		return true
	}
	return false
}

// isInterestingPath returns true for paths an AI agent or operator
// auditor should look at first — anything outside the normal build
// + system path tree. Conservative: errs on the side of inclusion.
func isInterestingPath(p string) bool {
	// Paths that commonly carry secrets or environment state.
	suspect := []string{
		"/etc/passwd",
		"/etc/shadow",
		"/etc/sudoers",
		"/etc/ssh/",
		"/etc/kubernetes/",
		"/.ssh/",
		"/.aws/",
		"/.docker/",
		"/.kube/",
		"/.gnupg/",
		"/proc/self/environ",
		"/proc/self/maps",
		"/proc/self/mem",
		"/proc/1/",
		"/dev/kvm",
		"/dev/mem",
		"/dev/kmsg",
		"/sys/kernel/security/",
		"/var/run/docker.sock",
		"/run/docker.sock",
		"/var/run/secrets/",
	}
	for _, s := range suspect {
		if strings.Contains(p, s) {
			return true
		}
	}
	return false
}

// snapshotPrePaths walks root and returns the set of absolute file
// paths that exist on disk RIGHT NOW. Called by runCmd immediately
// before c.Start() so the stat-fallback in TraceOutputs can later
// distinguish overwrites (path was in prePaths) from clean creations
// (path was NOT in prePaths). Skips:
//   - non-regular files (devices, sockets, pipes — not products)
//   - directories the user can't read (best-effort, log + continue)
//   - well-known build-cache trees that produce useless noise
//     (.git/, node_modules/, vendor/) since the verifier already
//     classifies these via CachePathMatcher.
//
// Bounded by maxPrePathEntries to prevent OOM on monster workdirs.
// complete is false when the walk stopped at that bound or skipped a
// subtree it could not read; the caller then cannot call any product a
// clean creation (pathhashSource).
// pathhashSource tags a stat-fallback product: an overwrite when the path
// existed before the trace, or when the pre-walk was incomplete and cannot
// say it did not.
func (rc *CommandRun) pathhashSource(p string) string {
	if _, preExisted := rc.prePaths[p]; preExisted || rc.prePathsIncomplete {
		return "trace-pathhash-overwrite"
	}
	return "trace-pathhash"
}

// maxPrePathEntries bounds the pre-walk. A var so a test can reach it.
var maxPrePathEntries = 1_000_000

// DefaultPrewalkSkipDirs lists the built-in directory basenames the
// pre-trace walk skips by default. Operators extend or override
// this set via --prewalk-skip-dir and --prewalk-include-dir.
//
// Exported so the override-audit regression test can find a
// matching CLI flag by string-grep without false negatives.
var DefaultPrewalkSkipDirs = []string{".git", "node_modules", "vendor", ".cache"}

func snapshotPrePaths(root string, extraSkip, includeOverride []string) (_ map[string]struct{}, complete bool) {
	if root == "" {
		return nil, true
	}
	complete = true
	out := make(map[string]struct{}, 4096)
	skipDirs := make(map[string]struct{}, len(DefaultPrewalkSkipDirs)+len(extraSkip))
	for _, n := range DefaultPrewalkSkipDirs {
		skipDirs[n] = struct{}{}
	}
	for _, n := range extraSkip {
		if n == "" {
			continue
		}
		skipDirs[n] = struct{}{}
	}
	// Most-specific wins: includes override both defaults and user skips.
	for _, n := range includeOverride {
		delete(skipDirs, n)
	}
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			complete = false // an unreadable subtree's files are not in the set
			return nil
		}
		if d.IsDir() {
			if _, skip := skipDirs[d.Name()]; skip && path != root {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if len(out) >= maxPrePathEntries {
			complete = false
			return filepath.SkipAll
		}
		out[recordedPath(path)] = struct{}{} // compared with recorded paths
		return nil
	})
	return out, complete
}

// pathHashIfExists returns a name-map digest for the file at path, or
// nil if the file doesn't exist / can't be read. Errors are swallowed
// here because outputs may legitimately disappear (the tracee writes
// then deletes a temp file). The caller decides whether nil should
// land in the attestation.
func pathHashIfExists(path string, hashes []cryptoutil.DigestValue) map[string]string {
	ds, err := cryptoutil.CalculateDigestSetFromFile(osPath(path), hashes) // path is a recorded name
	if err != nil {
		return nil
	}
	nameMap, err := ds.ToNameMap()
	if err != nil {
		return nil
	}
	return nameMap
}

// TraceBackendReason says why the resolved trace backend was chosen ("" when
// none was resolved), for the run summary.
func (rc *CommandRun) TraceBackendReason() string { return rc.traceBackendReason }

func (rc *CommandRun) TracingEnabled() bool {
	return rc.enableTracing
}

// StartedAt returns the wall-clock instant captured immediately before the
// command's exec.Start, on every run (traced or not). The product attestor's
// walk path uses it to decide whether a same-digest file was rewritten during
// the command window (mtime >= StartedAt → product). Zero if the command never
// started.
func (rc *CommandRun) StartedAt() time.Time {
	return rc.traceStartTime
}

// ReadSet is what the read-set recorder saw, or nil when none was requested or
// it could not run (the command then ran plain).
func (rc *CommandRun) ReadSet() *readset.ReadSet { return rc.readSet }

// ReadSetWall is the command's wall time from the recorder's start to its end.
func (rc *CommandRun) ReadSetWall() time.Duration { return rc.readSetWall }

func (r *CommandRun) runCmd(ctx *attestation.AttestationContext) error {
	if r.readSetRecorder != nil && r.enableTracing {
		return errors.New("a read-set recorder cannot be combined with a tracer")
	}
	// CommandContext (not Command) so configureProcessReaping can wire a
	// non-nil c.Cancel — os/exec REQUIRES the command be created with a
	// context before Cancel may be set, else Start() fails. ctx.Context()
	// defaults to context.Background() (never nil), so when no cancellable
	// context is plumbed the command simply never cancels and Cancel never
	// fires; WaitDelay remains the sole anti-hang guarantee on that path.
	workdir, workdirErr := r.traceWorkdir(ctx.WorkingDir())
	if workdirErr != nil {
		return notStarted(workdirErr)
	}
	c, nameErr := r.newCommand(ctx.Context(), r.Cmd[0], r.Cmd[1:], workdir)
	if nameErr != nil {
		return notStarted(nameErr)
	}
	c.Dir = workdir
	defer func() { r.waitState = c.ProcessState }()
	// Explicit Env, never inherited: withhold the CI OIDC credential variables
	// so the step cannot mint the signer's workflow identity (#9822). cilock's
	// own environment is untouched, so the signer still reads its token.
	// Built from c.Environ(), not os.Environ(): with Env still nil it applies
	// os/exec's PWD=<Dir> rewrite, which a hand-built Env would lose.
	c.Env = r.childEnviron(r.withCommandEnv(c.Environ()))
	r.childEnv0 = c.Env
	// The command's own variables are secrets to find in its output too.
	r.secrets = newSecretValuesFromEnv(append(os.Environ(), r.commandEnvPairs()...), ctx.EnvAdditionalKeys(), ctx.EnvExcludeKeys())
	// Snapshot the dir the tracee will actually run in, before any
	// post-exec cwd changes happen on the parent. Used by TraceOutputs
	// to resolve relative paths in fileOps.Writes / Renames.
	if c.Dir != "" {
		r.traceeWorkdir = c.Dir
	} else if cwd, cwdErr := os.Getwd(); cwdErr == nil {
		// exec.Command inherits parent cwd when Dir is empty.
		r.traceeWorkdir = cwd
	}
	stdoutBuffer := bytes.Buffer{}
	stderrBuffer := bytes.Buffer{}
	stdoutWriters := []io.Writer{&stdoutBuffer}
	stderrWriters := []io.Writer{&stderrBuffer}
	if ctx.OutputWriters() != nil {
		stdoutWriters = append(stdoutWriters, ctx.OutputWriters()...)
		stderrWriters = append(stderrWriters, ctx.OutputWriters()...)
	}

	if !r.silent {
		stdoutWriters = append(stdoutWriters, os.Stdout)
		stderrWriters = append(stderrWriters, os.Stderr)
	}

	stdoutWriter := io.MultiWriter(stdoutWriters...)
	stderrWriter := io.MultiWriter(stderrWriters...)
	c.Stdout = stdoutWriter
	c.Stderr = stderrWriter

	// Anti-hang guarantee. Because c.Stdout/c.Stderr are io.Writers
	// (not *os.File), os/exec wires the child's stdout/stderr through
	// INTERNAL os.Pipes and spawns copy goroutines; c.Wait() blocks
	// until those pipes hit EOF — which requires EVERY descendant that
	// inherited the write end to close it (i.e. exit). A wrapped build
	// that backgrounds a child outliving the main process (or a traced
	// grandchild stranded by ptrace/eBPF under concurrent cold builds)
	// keeps the write end open, so c.Wait() hangs FOREVER and the CI
	// step never returns. WaitDelay bounds the wait that happens AFTER
	// the wrapped process itself exits: its timer starts only on
	// process exit and force-closes the pipes (Wait returns
	// exec.ErrWaitDelay) if the I/O goroutines haven't finished by then.
	//
	// For a normal fast command no descendant holds the write end, the
	// goroutines hit EOF in microseconds, and WaitDelay never fires —
	// zero truncation of legitimate output. It fires ONLY in the
	// pathological lingering-descendant case, where the alternative is
	// hanging forever and capturing nothing. The window is generous so
	// a legitimately slow final flush from the real command is never
	// clipped. configureProcessReaping additionally puts the child in
	// its own process group and wires c.Cancel so the descendant GROUP
	// is killed, letting the pipes reach EOF naturally in the common
	// slow case and reserving the force-close strictly for truly stuck
	// descendants.
	c.WaitDelay = commandWaitDelay
	configureProcessReaping(c)

	// Record the program argv[0] resolved to, on every run. Here, after c.Dir
	// is set and BEFORE enableTracing or the privilege drop can rewrite c.Path,
	// from the lookup exec.Command already made (program_record.go). The guard
	// immediately before Start checks nothing rewrote the exec target since.
	programHashSet := ctx.Hashes()
	programSnap := r.recordProgram(c, programHashSet)

	// Under file capabilities every exit drops what is left; the normal path
	// has dropped it already (stage 2 below) and reports a failure itself.
	if filecap.Active() {
		defer func() {
			// A process that never parked was refused before the tracer
			// loaded (fileCapEnvCheck, or the untraced drop below failed),
			// and its other threads may hold the grant effective, which no
			// drop here reaches.
			if !filecap.Parked() {
				return
			}
			if err := filecap.DropAllBut(0); err != nil {
				panic(fmt.Sprintf("cilock could not drop its file capabilities: %v", err))
			}
		}()
	}
	if !r.enableTracing {
		if err := fileCapDrop(0); err != nil {
			return err
		}
	}
	if r.enableTracing {
		r.overhead = overheadClock{setupStart: time.Now()}
		defer r.closeBPFRunStats()
		enableTracing(c, r.traceFileContent)
		if err := fileCapEnvCheck(); err != nil {
			return notStarted(err)
		}
		// For the eBPF mode we MUST attach kprobes before the child
		// runs, otherwise we race the child's first openat. This
		// helper opens the consumer (attaching kprobes) when eBPF
		// mode is selected, or returns the trace-mode error with
		// remediation instructions when eBPF was requested but
		// unavailable. ptrace mode is a no-op. Under file capabilities it
		// is one of the few things that runs privileged, and only on its
		// own thread (filecap.Privileged).
		if err := filecap.Privileged(func() error { return r.preStartTracingSetup(c) }); err != nil {
			return notStarted(err)
		}
		// The close record preStartTracingSetup took, when no fanotify
		// session took it over.
		defer func() {
			if r.closeWatch != nil {
				r.closeWatch.Close()
				r.closeWatch = nil
			}
		}()
		// Build the cache classifier up front so the trace can consult
		// it DURING capture (the product attestor's SetCacheMatcher runs
		// later, after the trace). Same patterns the product attestor
		// uses. They classify what the build WROTE (a cache entry is no
		// product); a READ under them is a material like any other, so
		// neither fanotify nor the eBPF hasher skips one: the module cache
		// holds the dependency source a vulnerability match runs on.
		// Pinned to the tracee's workdir (c.Dir) so the generic temp-root
		// patterns do not classify the build's own tree when it runs from
		// /tmp, /var/tmp or macOS $TMPDIR: otherwise the hasher skips every
		// in-tree read and the materials vanish along with the products
		// (measured: 77 materials in /var/tmp vs 681 under /home).
		if r.cacheMatcher == nil {
			if m, _ := attestation.NewWorkdirCachePathMatcher(
				attestation.ResolveCachePatternSet(ctx.CachePatterns()), c.Dir); m != nil {
				r.cacheMatcher = m
			}
		}
		// Optional fanotify integrity gate. When enabled, EVERY
		// open() of a file under the workspace mount is synchronously
		// hashed by the kernel-blocking fanotify handler — zero drops
		// by construction. Falls back to BPF-only if the env var
		// requests auto-mode and fanotify is unavailable.
		var fanSession *fanotifySession
		var fanOutcome fanotifyOutcome
		err := filecap.Privileged(func() (err error) {
			fanSession, fanOutcome, err = maybeStartFanotify(c.Dir, buildEnvValue(c.Env, "TMPDIR"), buildEnvValue(c.Env, "HOME"))
			return err
		})
		if err != nil {
			return err
		}
		r.fanotifySession = fanSession
		r.fanotifyOutcome = fanOutcome
		// Admit fanotify senders by the eBPF tracer's fork lineage, not by
		// process group, from the build's first event (trbugs M4).
		r.fanotifySession.setBuildLineage(r.ebpfConsumer)
		// The group closes on every way out of runCmd, an error return or a
		// panic included: left open, every process cilock forks afterwards
		// (later attestors run git, pip, kubectl) holds it until it execs
		// (#15658). The paths that stop it themselves clear the field.
		defer func() {
			if r.fanotifySession != nil {
				_, _, _, _ = r.fanotifySession.stop()
				r.fanotifySession = nil
			}
		}()
		// An early return below must not leave this goroutine's thread in
		// the build's mount namespace; the normal path leaves right after
		// the fork.
		defer func() { _ = filecap.Privileged(fanSession.leaveMountNS) }()
		if fanOutcome.State == fanotifyUnavailable {
			// --hardening standard (the default) degrades here instead of
			// refusing; say so where the operator will see it, and the
			// predicate records it as a coverage gap.
			fmt.Fprintf(os.Stderr, "cilock-trace: fanotify unavailable (%s); file digests fall back to open-time "+
				"path hashes. Recorded as summary.coverage gap %q; use --hardening strict to require fanotify.\n",
				fanOutcome.Reason, GapFanotifyUnavailable)
		}
		// Stage 1 under file capabilities: the tracer is loaded and armed,
		// and from here on cilock reads paths the caller chose (the fs-verity
		// probe, the pre-walk, the exec target) and forks the build. This
		// thread, which the build forks from, drops every set but what
		// leaving the build's mount namespace after the fork still needs;
		// no thread holds anything effective (filecap.DropAllBut).
		keep := uint64(0)
		if fanSession != nil {
			keep = fileCapNamespaceKeep
		}
		if err := fileCapDrop(keep); err != nil {
			return err
		}
		// Optional fs-verity sealing of products. When the FS
		// supports it, every write-only file gets Merkle-rooted at
		// close time and the kernel refuses to read corrupted blocks
		// downstream. Auto mode silently skips on unsupported FS.
		fsvState, err := probeFsVerity(c.Dir)
		if err != nil {
			return err
		}
		r.fsVerityState = fsvState
		r.overhead.started = r.fanotifySession.runStarted()
	}
	// A traced build must not hold the tracer's privileges
	// (dropTracedPrivileges): as root it loses every capability, under sudo
	// it becomes the invoker, and CILOCK_TRACEE_USER chooses another user.
	// The record lands in _meta.host.tracee. An untraced run keeps the sudo
	// downgrade alone, as before.
	if r.enableTracing {
		if err := r.dropTracedPrivileges(c); err != nil {
			return err
		}
	} else {
		applyTraceePrivilegeDrop(c)
	}
	// A drop to another user repoints HOME, USER and LOGNAME at it
	// (setTraceeIdentityEnv); the toolchain state dirs follow what the build
	// was actually given.
	r.childEnv0 = c.Env
	r.fanotifySession.setBuildCredential(c)

	// Snapshot the workspace pre-state so TraceOutputs can later
	// distinguish (a) pre-existing files we never touched (skip),
	// (b) overwrites of pre-existing files (tag), and (c) clean
	// creations. Done immediately before c.Start() so the time
	// boundary is tight. A walk that could not see everything does not
	// abort the trace; it marks prePathsIncomplete instead.
	r.traceStartCoarse = coarseNow() // before the fine reading, so it is never the later of the two
	r.traceStartTime = time.Now()
	var prePathsComplete bool
	r.prePaths, prePathsComplete = snapshotPrePaths(r.traceeWorkdir, r.prewalkSkipDirs, r.prewalkIncludeDirs)
	r.prePathsIncomplete = !prePathsComplete

	// In the path of the action: nothing may exec a target other than the one
	// recorded, unless cilock names it as its own wrapper and records it.
	if testBeforeExecGuard != nil {
		testBeforeExecGuard(c)
	}
	r.guardExecTarget(programSnap, c, programHashSet)

	if r.enableTracing {
		r.inheritedFiles = inheritedFiles()
	}

	// Held from the fork until the trace is over (see pinTracerThread).
	defer pinTracerThread(c)()
	r.resProbe.arm()
	recording := false
	var recStart time.Time
	var startErr error
	if r.readSetRecorder != nil {
		// A host that cannot record runs the command plain: the cache then has
		// no key, and the verdict is the command's.
		if ok, _ := r.readSetRecorder.Available(); ok {
			if startErr = r.readSetRecorder.Start(c); startErr == nil {
				recording = true
				recStart = time.Now()
			} else if c.Process == nil && errors.Is(startErr, readset.ErrUnavailable) {
				startErr = nil
			}
		}
	}
	if !recording && startErr == nil {
		startErr = r.startUnderBuildIdentity(c, func() error { return startWithoutCollector(c, r.fanotifySession != nil) })
	}
	// The child has inherited the build mount namespace (or never started);
	// this thread goes back to the host's. If it cannot, its root or working
	// directory may not be cilock's, so the run stops here rather than collect
	// evidence through it.
	if leaveErr := filecap.Privileged(r.fanotifySession.leaveMountNS); leaveErr != nil && startErr == nil {
		_ = c.Process.Kill()
		_ = c.Wait()
		startErr = fmt.Errorf("restoring cilock's namespace after starting the build: %w", leaveErr)
	}
	// Stage 2 under file capabilities: nothing the trace does from here
	// needs a capability.
	if startErr == nil {
		if err := fileCapDrop(0); err != nil {
			_ = c.Process.Kill()
			_ = c.Wait()
			startErr = err
		}
	}
	if startErr == nil {
		r.resProbe.begin()
	}
	if startErr == nil && r.enableTracing {
		r.recordTraceeExec(c.Process.Pid)
	}
	if err := startErr; err != nil {
		if r.enableTracing {
			r.abortTracingSetup(c)
		}
		// If eBPF was pre-opened but Start failed, release the consumer.
		if r.ebpfConsumer != nil {
			_ = r.ebpfConsumer.Close()
			r.ebpfConsumer = nil
		}
		if r.fanotifySession != nil {
			_, _, _, _ = r.fanotifySession.stop()
			r.fanotifySession = nil
		}
		return notStarted(err)
	}

	// Scope the fanotify hash to the build's own process group now that the
	// child exists. configureProcessReaping set Setpgid, so the child is a
	// group leader whose pgid == its pid and its descendants inherit it. After
	// this, the handler releases every FOREIGN opener (the CI runner that
	// launched cilock, sibling build containers, host daemons) immediately
	// instead of blocking it on a hash — a foreign stall can make the runner
	// miss this step shell's exit and hang the job to its timeout. Nil-safe;
	// a no-op on non-Linux.
	if r.fanotifySession != nil && c.Process != nil {
		r.fanotifySession.setBuildPgid(c.Process.Pid)
	}
	if afterTraceeStart != nil {
		afterTraceeStart()
	}

	var err error
	if r.enableTracing { //nolint:nestif // sequential exit-handling: trace vs Wait, ExitError type assert, ignore-exit-code branch — each shallow check, refactor would obscure ordering
		traceStart := time.Now()
		r.Processes, err = r.trace(c, ctx)
		traceDuration := time.Since(traceStart)
		// The tracers report a clean-but-non-zero exit as an
		// *exitStatusError. Route it through the same outcome as the
		// untraced path so trace mode records the exit code as evidence
		// (and honours --ignore-command-exit-code) instead of dropping
		// the whole predicate.
		var xs *exitStatusError
		if errors.As(err, &xs) {
			err = r.exitOutcome(xs.Code, err)
		}
		// Wait for I/O copying goroutines to complete before reading buffers.
		// trace() uses ptrace to detect process exit, but exec's I/O goroutines
		// may still be flushing pipe data into stdoutBuffer/stderrBuffer.
		// c.WaitDelay (set in runCmd before Start) bounds this so a lingering
		// grandchild holding the pipe write-end can never hang us forever; on
		// expiry Wait returns exec.ErrWaitDelay, which we ignore here because
		// the trace already captured the authoritative exit status.
		_ = c.Wait() // exit status already captured by trace
		r.resProbe.stop()

		// Drain + merge fanotify digests (if enabled). Done BEFORE
		// summary build so Diagnostics see the merged count.
		var fanMulti, fanReused map[string]bool
		var fanOverflow bool
		var fanReusedNumbers map[[2]uint64]bool
		var fanBound map[uint32][32]byte
		if r.fanotifySession != nil {
			sess := r.fanotifySession
			if w, ok := r.closeWatch.(closeRecorder); ok {
				sess.closeWatch = w
				r.closeWatch = nil
			}
			fanDigests, fanCloseWrite, fanUnresolved, fanStats := sess.stop()
			r.fanotifySession = nil
			r.fanotifyExited = sess.exited
			r.closeWrites = sess.closeWrites
			merged, only, writeOpenClaimed := mergeFanotifyDigests(r.Processes, fanDigests, sess.order)
			r.fanotifyDigestsMerged = uint64(merged)
			r.fanotifyOnlyDigests = only
			r.fanotifyWriteOpenClaimed = writeOpenClaimed
			// FAN_CLOSE_WRITE digests are the kernel-hashed FINAL content of
			// files the tracee wrote+closed — authoritative product content,
			// captured without the lossy eBPF write-tap. TraceOutputs emits
			// these as products.
			r.fanotifyProductDigests = fanCloseWrite
			r.fanotifyUnresolvedProducts = fanUnresolved
			r.fanotifyEventsHashed = fanStats.EventsHashed
			r.overhead.fanotify = &blockedTime{wall: fanStats.PermWait.Wall, sum: fanStats.PermWait.Sum, n: fanStats.PermWait.Events}
			r.overhead.fanHash = fanStats.PermWait.Hash
			r.fanotifyTimeouts = fanStats.HandlerTimeouts
			r.fanotifyQueueOverflows = fanStats.QueueOverflows
			r.fanotifyDigestsCapHit = fanStats.DigestsCapHit
			r.fanotifyIgnoreMarksAdded = fanStats.IgnoreMarksAdded
			r.fanotifyIgnoreMarkErrors = fanStats.IgnoreMarkErrors
			r.fanotifyIgnoreMarksRemoved = fanStats.IgnoreMarksRemoved
			r.fanotifyIgnoreMarkRemoveErrors = fanStats.IgnoreMarkRemoveErrors
			r.fanotifyUnobservedRewriteWindows = fanStats.UnobservedRewriteWindows
			r.fanotifySharedWritesWhileIgnored = fanStats.SharedWritesWhileIgnored
			r.fanotifyReaderFailures = fanStats.ReaderFailures
			r.fanotifyKernelDenials = fanStats.KernelDenials
			r.fanotifyPgidLeaderUnbound = fanStats.PgidLeaderUnbound
			r.fanotifyLineage = [4]uint64{fanStats.LineageAdmitted, fanStats.LineageRejected, fanStats.LineageDisputed, fanStats.LineageUndecided}
			r.fanotifyInflightStalls = fanStats.InflightStalls
			r.fanotifyPreStartEvents = fanStats.PreStartEvents
			r.fanotifyPreStartUndecided = fanStats.PreStartUndecided
			r.fanotifyPreStartBuild = fanStats.PreStartBuild
			r.fanotifyPreStartWindowNanos = fanStats.PreStartWindowNanos
			r.fanotifyCloseWritesNoFd = fanStats.CloseWritesNoFd
			fanMulti = sess.order.multiFilePaths()
			fanReused = sess.order.reusedInodePaths()
			fanOverflow = sess.order.identityTrackingOverflowed()
			fanReusedNumbers = sess.order.reusedInodeNumbers()
			fanBound = sess.order.boundDigests()
		}
		// A name that led to more than one file during the run: each
		// reader's one digest of it stands for one of them (multi_file.go).
		// After the merge, so its promotion of unhashed opens cannot undo it.
		markMultiFileReads(r.Processes, multiFilePaths(r.Processes, fanMulti), fanotifyReuse{paths: fanReused, numbers: fanReusedNumbers, overflow: fanOverflow, bound: fanBound})
		markUnreadOpens(r.Processes, r.unreadReleases)
		finalizeBuildWrittenReads(r.Processes)
		// ptrace hashed each counter a Go tool keeps at its open; the eBPF
		// backend leaves those opens unhashed (tool_state.go, #25497).
		if r.resolvedTraceBackend == TraceBackendPtrace {
			unhashToolStateReads(r.Processes, toolStateRules(r.childEnv0))
		}
		r.overhead.detached = time.Now()

		// Build the AI-agent-friendly summary from the captured
		// Processes data. Runs once, after the trace completes.
		// Tiny CPU cost (one pass over the slice) for a big UX win
		// — readers can triage the build in <5 KB instead of 20 MB.
		r.Summary = buildTraceSummary(r.Processes, traceDuration)
		// V2 Phase 5: surface the diagnostics that were stashed
		// during the trace into the Summary so they survive in the
		// signed attestation. Without this, operators can only see
		// ringbuf drops in the log output at trace time — they're
		// invisible to anyone verifying the stored attestation later.
		if r.Summary != nil {
			r.Summary.Diagnostics.RingbufOpenatDrops = r.ringbufDropOpenat
			r.Summary.Diagnostics.RingbufReadTapDrops = r.ringbufDropReadTap
			r.Summary.Diagnostics.RingbufDropsBy = r.ringbufDropsBy
			r.Summary.Diagnostics.PartialReadFallbacks = r.partialReadFallbacks
			r.Summary.Diagnostics.FallbackHashFailures = r.fallbackHashFailures
			// Walk processes to count UnhashedOpens entries — explicit
			// per-process gaps with reasons, visible to verifiers.
			// HashFailureSilentDrops counts at the dispatch source:
			// the failure was dropped because the same path was
			// already cleanly hashed in the same process. Sum of
			// (silentByDigest + silentByDedup) is the residual after
			// counting newly-added UnhashedOpens entries.
			// After the fanotify merge: an open fanotify hashed keeps its
			// digest; a credited one still unhashed is build-written, and a
			// voided one still unhashed is the writers-unproven gap.
			_, voidedLeft := markBuildWrittenOpens(r.Processes)
			if r.writersCapture != nil {
				r.writersCapture.Voided = voidedLeft
			}
			unhashedTotal, unhashedPseudo, unhashedBuilt := countUnhashedOpens(r.Processes)
			r.Summary.Diagnostics.UnhashedOpensTotal = unhashedTotal
			r.Summary.Diagnostics.UnhashedOpensPseudoFS = unhashedPseudo
			r.Summary.Diagnostics.UnhashedOpensBuildWritten = unhashedBuilt
			r.Summary.ToolStateOpens = collectToolStateOpens(r.Processes, toolStateRules(r.childEnv0))
			r.Summary.Diagnostics.UnhashedOpensToolState = toolStateOpenCount(r.Summary.ToolStateOpens)
			r.Summary.Diagnostics.HashFailureSilentDrops = r.hashSilentByDigest + r.hashSilentByDedup
			r.Summary.Diagnostics.CacheReadsRecorded = r.cacheReadsRecorded
			r.Summary.Diagnostics.ExecCmdlinesUnread = r.execCmdlinesUnread
			r.Summary.Diagnostics.ExecCmdlinesTruncated = r.execCmdlinesTruncated
			if r.resolvedTraceBackend == TraceBackendEBPF {
				r.Summary.Diagnostics.ExecsUndigested = countExecsUndigested(r.Processes, r.execImagesUnnamed)
			}
			r.Summary.Diagnostics.EBPFNamesUnverified = r.ebpfNamesUnverified
			r.Summary.Diagnostics.EBPFUnnamedRmdirs = r.ebpfUnnamedRmdirs
			r.Summary.Diagnostics.EBPFMmapsUnnamed = r.ebpfMmapsUnnamed
			r.Summary.Diagnostics.EBPFSendHookAttached = r.ebpfSendHookAttached
			r.Summary.Diagnostics.EBPFWriteHooksMissing = r.writeHooksMissing
			r.Summary.Diagnostics.EBPFWriteHooksNotInKernel = r.writeHooksNotInKernel
			r.Summary.Diagnostics.WrittenFilesRecorded = r.writtenFilesRecorded
			r.Summary.Diagnostics.PoolHashesDeferredToFanotify = r.poolHashesDeferred
			r.Summary.Diagnostics.OpensRecorded, r.Summary.Diagnostics.FanotifyOnlyOpens =
				countOpens(r.Processes, r.fanotifyOnlyDigests, execLoaderNames)
			if d := r.Summary.Diagnostics; d.OpensRecorded == 0 && d.FanotifyOnlyOpens > 0 {
				log.Errorf("(trace) the tracer recorded no open while fanotify hashed %d files the build opened: "+
					"the trace lost them (coverage gap %s)", d.FanotifyOnlyOpens, GapOpensUnrecorded)
			}
			r.Summary.Diagnostics.EventsRejectedByUserspace = r.eventsRejected
			r.Summary.Diagnostics.ExecsRejectedByUserspace = r.execsRejected
			r.Summary.Diagnostics.EventsAdmittedUnproven = r.eventsAdmittedUnproven
			r.Summary.Diagnostics.ProcessesGroupOnly = r.processesGroupOnly
			r.Summary.Diagnostics.ProbeEventsMissed = r.probeMisses.Missed
			r.Summary.Diagnostics.ProbeEventsMissedBy = r.probeMisses.By
			r.Summary.Diagnostics.ProbesMissedUnmeasured, r.Summary.Diagnostics.EntryProbesMissedUnmeasured =
				unmeasuredProbes(r.probeMisses, r.hardeningStrict)
			r.Summary.Diagnostics.KprobeSkipsUncounted = r.probeMisses.KprobeSkipsUncounted
			if r.resolvedTraceBackend == TraceBackendEBPF {
				r.Summary.Diagnostics.OpenWitnessAttached = r.openWitness.Attached
				r.Summary.Diagnostics.OpenWitnessInWindow = r.openWitness.InWindow
				r.Summary.Diagnostics.OpenWitnessExec = r.openWitness.Exec
				r.Summary.Diagnostics.OpenWitnessIOWorker = r.openWitness.IOWorker
				r.Summary.Diagnostics.OpenWitnessUnrecorded = r.openWitness.Unrecorded
				r.Summary.Diagnostics.OpenWitnessPidfs = r.openWitness.Pidfs
				r.Summary.Diagnostics.OpenWitnessInternal = r.openWitness.Internal
				r.Summary.Diagnostics.OpenHooks = r.openHooks
				if n := r.openWitness.Unrecorded; n > 0 {
					log.Errorf("(trace) the kernel opened %d files for the build outside any hooked open syscall "+
						"(open, creat, compat or io_uring inline); the trace did not record them (coverage gap %s)",
						n, GapOpensUnrecorded)
				}
			}
			r.Summary.Diagnostics.Capture = r.captureDiagnostics()
			r.Summary.Diagnostics.Overhead = r.overhead.diagnostics(r.resolvedTraceBackend, overheadStatsRequested())
			// macOS sandbox-report counters, including the size of the
			// discard pile. Nil (and absent from the wire) everywhere else.
			r.Summary.Diagnostics.Darwin = r.darwinTraceDiag
			r.recordFanotifyDiagnostics(&r.Summary.Diagnostics)
			if len(r.fanotifyOnlyDigests) > 0 {
				r.Summary.FanotifyOnlyDigests = r.fanotifyOnlyDigests
			}
			// Annotate mmap / zero-copy syscall events with their
			// digest source so verifiers can trust-tier per event.
			// fanotify-on-time digest is strongest (kernel-synchronous);
			// openat-path-hash is weaker (race window between openat
			// and our hash). Empty source means no digest captured
			// (e.g., mmap without prior fanotify, or zero-copy syscall).
			annotateDigestSources(r.Processes, r.Summary.Diagnostics.FanotifyAvailable, r.fanotifyOnlyDigests)
			// fs-verity sealing stats. Surfaced even when count is 0
			// so the JSON can convey "this trace had fs-verity active
			// but no products were sealed" (e.g. read-only workload).
			if r.fsVerityState != nil {
				r.Summary.Diagnostics.FsVerityAvailable = r.fsVerityState.Available
				r.Summary.Diagnostics.FsVerityFilesSealed = r.fsVerityState.Sealed.Load()
				r.Summary.Diagnostics.FsVeritySealFailures = r.fsVerityState.SealFailures.Load()
			}
			r.Summary.Diagnostics.PtraceSyscallStopsLost = r.ptraceSyscallStopsLost
			r.Summary.Diagnostics.PtraceSeccomp = r.ptraceSeccomp
			r.Summary.Diagnostics.PtracePathsResolvedAtEntry = r.ptracePathsResolvedAtEntry
			r.Summary.Diagnostics.PtraceDescendantsKilled = r.ptraceDescendantsKilled
			r.Summary.Diagnostics.PtraceDescendantsUnconfirmed = r.ptraceDescendantsUnconfirmed
			r.Summary.Diagnostics.EBPFDescendantsKilled = r.ebpfDescendantsKilled
			r.Summary.Diagnostics.EBPFDescendantsUnconfirmed = r.ebpfDescendantsUnconfirmed
			r.Summary.Diagnostics.PtraceNameRaces = r.ptraceNameRaces
			r.Summary.Diagnostics.PtraceNamesUnproven = r.ptraceNamesUnproven
			if r.ptraceLookupsObserved {
				r.Summary.Diagnostics.LookupsObserved = []string{LookupKindProbe, LookupKindListing}
				// A syscall stop the tracer could not read may have held a lookup.
				r.Summary.Diagnostics.LookupsLost = r.ptraceLookupsLostTotal()
				r.Summary.Diagnostics.LookupsInheritedSeccomp = r.ptraceLookupsInheritedSeccomp
			}
			r.Summary.Diagnostics.InheritedFiles = uncoveredInheritedFiles(r.inheritedFiles, r.inheritedSeeded)
			r.Summary.Diagnostics.ClockSteppedBackMs = clockSteppedSince(r.traceStartTime, time.Now()).Milliseconds()
			r.Summary.Diagnostics.PtraceIOUringDenied = r.ptraceIOUringDenied
			r.Summary.Diagnostics.PtraceIOUringUntraced = r.ptraceIOUringUntraced
			r.Summary.Diagnostics.PtraceOpenat2Refused = r.ptraceOpenat2Refused
			r.Summary.Diagnostics.PtraceOpenat2Unproven = r.ptraceOpenat2Unproven
			r.Summary.Diagnostics.PtraceFilesReceived = r.ptraceFilesReceived
			r.Summary.Diagnostics.PtraceMemoryCrossProcess = r.ptraceMemoryCrossProcess
			r.Summary.Diagnostics.PtraceClonesUntraced = r.ptraceClonesUntraced
			r.Summary.Diagnostics.PtraceSetIDBrokered = r.ptraceSetIDBrokered
			// Coverage is derived LAST, from the diagnostics just
			// assembled, so it can never disagree with them.
			r.Summary.Coverage = deriveTraceCoverage(traceCoverageInput{
				Backend:     r.resolvedTraceBackend,
				Diagnostics: r.Summary.Diagnostics,
				Fanotify:    r.fanotifyOutcome,
			})
			if r.resolvedCaptureMode != "" {
				r.Summary.CaptureMode = r.resolvedCaptureMode
				// TraceModeDetail differentiates the backend within
				// a mode — "ebpf" vs "ptrace" for trace, "fs-verity"
				// vs "streaming-hash" for walk, etc. For now we map
				// trace → backend; future phases (IMA, fentry) will
				// expand this.
				switch r.resolvedCaptureMode {
				case "trace":
					// Prefer the concrete backend resolved at dispatch ("ebpf" /
					// "ptrace+seccomp") so auto-select runs name their backend;
					// fall back to the env *request* only when no backend was
					// recorded (e.g. a non-Linux build that never dispatched a trace).
					if r.resolvedTraceBackend != "" {
						r.Summary.TraceModeDetail = r.resolvedTraceBackend
					} else if traceMode := os.Getenv(EnvVarTraceMode); traceMode != "" {
						r.Summary.TraceModeDetail = traceMode
					}
				}
			}
		}
		// Fail-closed gate. If the operator requested strict
		// attestation honesty, reject the attestation when any
		// drop / loss / timeout occurred. Surfaces a verifier-
		// actionable error rather than a silently-incomplete record.
		if r.requireZeroDrops {
			if gateErr := r.zeroDropsGate(); gateErr != nil {
				return gateErr
			}
		}
	} else {
		if recording {
			rs, werr := r.readSetRecorder.Wait()
			r.readSet, err = &rs, werr
			r.readSetWall = time.Since(recStart)
		} else {
			err = c.Wait()
		}
		r.resProbe.stop()
		if exitErr, ok := err.(*exec.ExitError); ok {
			err = r.exitOutcome(exitErr.ExitCode(), exitErr)
		} else if errors.Is(err, exec.ErrWaitDelay) {
			// The wrapped command itself exited cleanly; WaitDelay only fired
			// because a lingering descendant kept the inherited stdout/stderr
			// pipe write-end open past process exit. We force-closed the pipes
			// and captured the output we had — far better than hanging the CI
			// step forever. Don't propagate this as a command failure.
			err = nil
		}
	}

	// The env-value pass runs first on every recorded string (secret_values.go).
	r.Stdout = redactOutput(r.secrets.scrub(stdoutBuffer.String()))
	r.Stderr = redactOutput(r.secrets.scrub(stderrBuffer.String()))
	// Same leak via sibling SIGNED sinks. Two more env-derived string fields
	// reach the v0.2 predicate (signed + uploaded to Archivista) verbatim:
	//
	//  - r.Cmd: the operator's command argv. The shell expands a secret env var
	//    into it BEFORE cilock starts (`cilock run -- mytool --token=$MY_API_TOKEN`
	//    arrives as `["mytool","--token=<secret>"]`), and ToV02 signs it as the
	//    top-level `cmd`. Redact here — AFTER exec at line 1773, so execution is
	//    unaffected; the only remaining reader is the marshal.
	//  - each traced process's Cmdline: read verbatim from /proc/<pid>/cmdline
	//    and interned into the signed Cmdlines[] table (every process, not just
	//    the top one).
	//
	// Both expand the secret into argv, so they would leak even with
	// stdout/stderr scrubbed. (Environ is the other env-derived field, but ToV02
	// deliberately DROPS it, so it never reaches the signed bytes — see
	// v2_marshal.go.)
	r.redactRecordedCommand()
	return err
}

// exitStatusError is how the tracers report "the wrapped command ran to
// completion and exited non-zero". It is distinct from a trace failure (which
// stays a plain error) so runCmd can tell an observed outcome from a failure
// to observe. Message matches exec.ExitError's for log continuity.
type exitStatusError struct{ Code int }

func (e *exitStatusError) Error() string { return fmt.Sprintf("exit status %d", e.Code) }

// exitOutcome records a non-zero exit and decides what Attest returns for it.
//
// The command RAN and WAS OBSERVED — the exit code is the observation, and
// stdout/stderr/products are real. Before this, Attest returned the raw
// exec error, which the workflow reads as "could not observe" and DROPS the
// command-run predicate from the signed collection: the one run a policy most
// wants to read (`exitcode == 0`, the failing test output) had no command-run
// attestation at all. A DetectionError keeps the payload in the collection
// while remaining a fatal leg, so `cilock run` itself still exits non-zero
// (attestation.DetectionError, workflow.evidenceIsRecordable).
//
// With --ignore-command-exit-code the exit code is recorded and no error is
// returned, so postproduct attestors (sarif/sbom/vex/...) still fire for tools
// that exit non-zero on findings. Policy Rego still sees the real code via
// `exitcode`.
func (r *CommandRun) exitOutcome(code int, cause error) error {
	r.ExitCode = code
	if r.ignoreExitCode {
		return nil
	}
	verdict := attestation.NewDetectionError(fmt.Sprintf("command %sexited with status %d", commandForMessage(r.Cmd, r.keepArgs), code))
	if cause == nil {
		return verdict
	}
	return fmt.Errorf("%w (%w)", verdict, cause)
}

// maxCommandInMessage bounds the command an exit message quotes: an inline
// script can run to kilobytes, and the message is one log line.
const maxCommandInMessage = 120

// commandForMessage renders argv for the exit message as a backquoted,
// shell-quoted command followed by a space, or "" when there is none. The
// message is logged and printed, so the argv is masked the way the signed
// predicate's cmd is (redactArgv), on a copy: r.Cmd is redacted for the
// marshal later, in one place.
func commandForMessage(argv, keepArgs []string) string {
	if len(argv) == 0 {
		return ""
	}
	masked := append([]string(nil), argv...)
	redactArgvKeeping(masked, keepArgs)
	parts := make([]string, len(masked))
	for i, a := range masked {
		parts[i] = shellWordForMessage(a)
	}
	s := strings.Join(parts, " ")
	if r := []rune(s); len(r) > maxCommandInMessage {
		s = string(r[:maxCommandInMessage]) + "..."
	}
	return "`" + s + "` "
}

func shellWordForMessage(a string) string {
	if a != "" && strings.IndexFunc(a, func(c rune) bool {
		return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("_./:=@%+,-", c))
	}) < 0 {
		return a
	}
	return "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
}

// resolvedWorkdir returns the directory the wrapped command should run in,
// resolved through the OS: absolute, symlink-free. An empty workdir (no
// --workingdir) resolves the inherited process cwd the same way, so the
// child always gets a kernel path in both cwd and $PWD (os/exec sets PWD to
// Dir when Dir is absolute).
//
// Why: `cilock run -- syft dir:.` from a checkout under /tmp — a symlink to
// /private/tmp on macOS — walked /private/tmp for twenty minutes. syft reads
// `.` through $PWD, gets the symlinked spelling, resolves it to a path that
// is not "under" that spelling, and re-roots at the parent. cilock already
// resolves its own bookkeeping through the OS (script operands, workdir
// hashing); the tracee must see the same directory, so `.` means the
// repository root. Falls back to the raw value if resolution fails; the
// exec will surface that error itself.
func resolvedWorkdir(workdir string) string {
	dir := workdir
	if dir == "" {
		cwd, err := os.Getwd()
		if err != nil {
			return workdir
		}
		dir = cwd
	}
	if !filepath.IsAbs(dir) {
		// Concatenate, do NOT filepath.Abs/Join: those Clean lexically, and
		// `work/link/..` must reach the kernel with the symlink intact so
		// EvalSymlinks answers `other`, not `work` (see
		// TestAttestResolvesSymlinkedWorkingDirectoryThroughTheOS).
		cwd, err := os.Getwd()
		if err != nil {
			return workdir
		}
		dir = cwd + string(os.PathSeparator) + dir
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return workdir
	}
	return resolved
}

// redactedOutputValue replaces a sensitive value found in captured output.
const redactedOutputValue = "[REDACTED]"

// minRedactableValueLen guards against pathological over-redaction: replacing a
// very short env value (e.g. "1" or "ci") would scrub unrelated text from the
// logs. Real credentials are long, so we only redact values at least this long.
const minRedactableValueLen = 8

// sensitiveEnvKeySubstrings identifies environment variables whose VALUE is a
// credential. Unlike the environment attestor's DefaultSensitiveEnvList — which
// is deliberately broad (`*KEY*`, `*PAT*`) because obfuscating a captured var is
// harmless — output redaction must be CONSERVATIVE: a false positive scrubs
// innocent text from the signed logs (e.g. a broad `KEY`/`PAT` would mangle
// `MONKEY`/`PATH` values). These substrings appear only in real secret vars.
var sensitiveEnvKeySubstrings = []string{
	"TOKEN", "SECRET", "PASSWORD", "PASSWD", "PASSPHRASE", "CREDENTIAL",
	"PRIVATE_KEY", "ACCESS_KEY", "APIKEY", "API_KEY", "SIGNING_KEY", "SSH_KEY",
}

func isSensitiveEnvKey(key string) bool {
	upper := strings.ToUpper(key)
	for _, s := range sensitiveEnvKeySubstrings {
		if strings.Contains(upper, s) {
			return true
		}
	}
	return false
}

// redactSensitiveEnvValues masks the values of sensitive environment variables
// wherever they appear in captured command output, before that output is signed
// into evidence shipped to Archivista + CI artifacts. command-run is always-run
// and captures stdout/stderr verbatim, so a secret echoed into the logs (the
// common leak) would otherwise be re-published. This closes that case; it cannot
// catch a secret that was never in the environment (e.g. typed inline).
func redactSensitiveEnvValues(s string) string {
	if s == "" {
		return s
	}
	for _, val := range sensitiveEnvValues() {
		s = strings.ReplaceAll(s, val, redactedOutputValue)
	}
	return s
}

// redactSecretKeyedValue masks the value of an argv element whose key names
// a secret, as isSensitiveEnvKey reads a variable's name with '.' and '-' read
// as '_': "-Dpassword=…", "-Dgpg.passphrase=…", "--client-secret=…",
// "NPM_TOKEN=…" (#13610). The value is a credential typed inline, which
// redactSensitiveEnvValues cannot see, and the URL scrub sees only when it has
// a userinfo's shape. The key is kept, so the record still says which property
// was set. Only an assignment key counts (isAssignmentKey): in
// "token:c2VjcmV0MQ==@proxy:3128" the first '=' is base64 padding inside a
// password, and splitting there would sign the password and drop the at-sign
// the URL scrub needs. Callers run the URL scrub first for the same reason. A
// key that names a file, path or directory, and a boolean value, are not
// secrets.
func redactSecretKeyedValue(arg string) string {
	key, value, ok := strings.Cut(arg, "=")
	if !ok || value == "" || value == redact.Marker || value == redactedOutputValue || !isAssignmentKey(key) {
		return arg
	}
	if !isSecretKeyName(key) || strings.EqualFold(value, "true") || strings.EqualFold(value, "false") {
		return arg
	}
	return key + "=" + redact.Marker
}

// isAssignmentKey reports whether key is a variable, property or flag name:
// up to two leading '-', then [A-Za-z_][A-Za-z0-9_.-]*. "-Dgpg.passphrase",
// "--client-secret" and "NPM_TOKEN" are; "token:c2Vj", a URL and a script
// are not.
func isAssignmentKey(key string) bool {
	name := key
	for range 2 {
		name = strings.TrimPrefix(name, "-")
	}
	if name == "" || !(name[0] == '_' || name[0] >= 'a' && name[0] <= 'z' || name[0] >= 'A' && name[0] <= 'Z') {
		return false
	}
	for i := 1; i < len(name); i++ {
		b := name[i]
		if !(b == '_' || b == '.' || b == '-' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9') {
			return false
		}
	}
	return true
}

// isSecretKeyName reports whether a key or flag names a secret: isSensitiveEnvKey
// with '.' and '-' read as '_', unless it names a file, path or directory.
func isSecretKeyName(key string) bool {
	name := strings.NewReplacer(".", "_", "-", "_").Replace(strings.ToUpper(key))
	if !isSensitiveEnvKey(name) {
		return false
	}
	for _, suffix := range []string{"FILE", "PATH", "DIR"} {
		if strings.HasSuffix(name, suffix) {
			return false
		}
	}
	return true
}

// sensitiveEnvValues returns the values redactSensitiveEnvValues masks, in
// the order it masks them.
func sensitiveEnvValues() []string {
	var vals []string
	for _, kv := range os.Environ() {
		key, val, found := strings.Cut(kv, "=")
		if !found || len(val) < minRedactableValueLen || !isSensitiveEnvKey(key) {
			continue
		}
		vals = append(vals, val)
	}
	return vals
}

// redactSensitiveEnvValuesInCmdline is redactSensitiveEnvValues over the
// bytes of /proc/<pid>/cmdline, argv joined by NULs, where a NUL matches a
// space: it masks exactly what redactSensitiveEnvValues masks in the line
// with its NULs turned into spaces, which is how a Cmdline was scrubbed
// before its elements were read apart. A value the shell split into two
// elements ("https://u:p@host tail" expanded unquoted) is masked whole, and
// the elements it spans become one.
func redactSensitiveEnvValuesInCmdline(raw string) string {
	if raw == "" {
		return raw
	}
	spaced := strings.ReplaceAll(raw, "\x00", " ")
	for _, val := range sensitiveEnvValues() {
		if !strings.Contains(spaced, val) {
			continue
		}
		var masked, maskedSpaced strings.Builder
		pos := 0
		for {
			i := strings.Index(spaced[pos:], val)
			if i < 0 {
				break
			}
			i += pos
			masked.WriteString(raw[pos:i])
			masked.WriteString(redactedOutputValue)
			maskedSpaced.WriteString(spaced[pos:i])
			maskedSpaced.WriteString(redactedOutputValue)
			pos = i + len(val)
		}
		masked.WriteString(raw[pos:])
		maskedSpaced.WriteString(spaced[pos:])
		raw, spaced = masked.String(), maskedSpaced.String()
	}
	return raw
}

// redactOutput is the scrub every recorded string of command text goes
// through: stdout, stderr, the top-level argv and each traced Cmdline. It
// takes out two things and changes no other byte:
//
//   - the value of a sensitive environment variable, found by the variable's
//     NAME (redactSensitiveEnvValues);
//   - the userinfo of a URL, found by its SHAPE (redact.URLCredentialsInText).
//     A credentialed proxy lives under HTTP_PROXY, which is not a secret
//     name, and a password typed into "curl -x http://u:pw@proxy" was never
//     in the environment at all. This is the rule the environment attestor
//     applies to the values it records, read word by word over text;
//   - the value of a query parameter named for a credential, as a presigned
//     URL's X-Amz-Signature is (redact.URLQueryCredentialsInText). Such a
//     value runs to the next '&' or the end of its line, so the rest of that
//     line goes with it.
func redactOutput(s string) string {
	return redact.URLQueryCredentialsInText(redact.URLCredentialsInText(redactSensitiveEnvValues(s)))
}

// redactArgv masks sensitive env-var values out of an argv slice in place. Used
// for the top-level r.Cmd, which the shell expands a secret into before cilock
// starts and which ToV02 signs as the predicate's `cmd`. Element 0 is a program
// path; the conservative helper leaves it untouched (a path won't equal a >=8
// char secret value), so passing the whole slice is safe.
//
// An element that is a URL is read whole (redact.URLCredentialsInArg), so a
// WHATWG userinfo with a space in it ("http://u:my pw@proxy:3128") goes too.
func redactArgv(argv []string) {
	redactArgvKeeping(argv, nil)
}

// redactProcessCmdlines masks sensitive env-var values out of every traced
// process's Cmdline before that slice is interned into the v0.2 predicate's
// signed Cmdlines[] table (and uploaded to Archivista). Each Cmdline is read
// verbatim from /proc/<pid>/cmdline, so an env secret expanded into argv (e.g.
// `mytool --token=$MY_API_TOKEN`) would otherwise be re-published in the signed
// evidence — the same leak the stdout/stderr redaction closes, via a sibling
// sink. Applied to ALL processes, not just the top one. Uses the same
// conservative helper for consistency.
//
// By here a Cmdline is one line of text, its argv elements joined by spaces.
// The sensitive values were masked, and then the URL userinfo of each element
// taken out, before that join, where the elements were still apart
// (procCmdline); this pass reads the line as text.
//
// Each Argv element gets the same scrub, and the list is then kept only if
// it still joins to the scrubbed line (argvMatching): a pattern the line's
// scrub found across two elements, which neither element's scrub saw, drops
// the list rather than sign what the line no longer carries.
func redactProcessCmdlines(processes []ProcessInfo) {
	for i := range processes {
		processes[i].Cmdline = redactOutput(processes[i].Cmdline)
		for j := range processes[i].Argv {
			processes[i].Argv[j] = redactOutput(processes[i].Argv[j])
		}
		processes[i].Argv = argvMatching(processes[i].Argv, processes[i].Cmdline)
	}
}

// scriptWorkdir resolves the directory relative script operands are read
// against, mirroring what runCmd will set c.Dir to.
//
// It must return an ABSOLUTE directory. Leaving it empty still resolves to the
// same place (Go resolves a relative path against the process CWD, which is
// exactly runCmd's own fallback), but it records a bare relative path such as
// "scan.sh" into signed evidence — a claim a verifier cannot resolve later
// without guessing which directory it meant.
func (rc *CommandRun) scriptWorkdir(ctx *attestation.AttestationContext) string {
	if dir := ctx.WorkingDir(); dir != "" {
		// NOT filepath.Abs. Abs calls Clean, and Clean removes `..` LEXICALLY —
		// it deletes the preceding component from the string without knowing
		// what that component was. runCmd hands this same value to exec.Cmd.Dir
		// verbatim, and the kernel does the opposite: it follows the component
		// first and applies `..` to wherever it landed. With `work/link/..`
		// where link is a symlink, those are two different directories, and
		// capture then hashed a real file with a real digest that the command
		// never opened.
		//
		// Making it absolute WITHOUT cleaning keeps the `..` intact all the way
		// into hydrateScriptRef, which already hands such paths to EvalSymlinks
		// — the one place in this attestor that resolves `..`, and the same fix
		// an earlier round applied to operands. This is that fix applied to the
		// class rather than to the instance.
		if abs, ok := absoluteAttemptedPath(dir, ""); ok {
			return abs
		}
		return dir
	}
	if cwd, err := getwd(); err == nil {
		return cwd
	}
	return rc.traceeWorkdir
}

// scriptCaptureMode resolves the configured capture mode, defaulting to
// identity. An unset field means "caller predates this option", not "caller
// asked for nothing" — defaulting to off would leave every existing caller
// with no script evidence and no indication that any was available.
func (rc *CommandRun) scriptCaptureMode() ScriptCaptureMode {
	switch rc.scriptCapture {
	case ScriptCaptureOff, ScriptCaptureIdentity, ScriptCaptureContent:
		return rc.scriptCapture
	default:
		return ScriptCaptureIdentity
	}
}

// buildEnvValue is key's value in the build's environment: env as the
// command will get it (exec.Cmd.Env), or cilock's own when env is nil,
// which the command then inherits. The last assignment wins, as for exec.
func buildEnvValue(env []string, key string) string {
	if env == nil {
		env = os.Environ()
	}
	v := ""
	for _, kv := range env {
		if k, val, ok := strings.Cut(kv, "="); ok && k == key {
			v = val
		}
	}
	return v
}

// BackendSeccompNotify names the seccomp user-notification read-set recorder.
// It is a cache-key recorder (entry-only, check-then-use race, no exit values,
// no exec binding), not a command-run tracer, so it can never be the tracer
// behind a build attestation.
const BackendSeccompNotify = "seccomp-notify"

// RejectNonTracerBackend refuses a tracer-backend request that names a
// recorder which is not a command-run tracer. Both the CILOCK_TRACE_MODE
// reader and the --capture-mode suffix parser call it, so the two spellings
// give one answer. The comparison is case-insensitive and trims space: a
// refusal that a stray capital or blank slips past would be a bypass, not a
// typo guard.
func RejectNonTracerBackend(name string) error {
	if strings.EqualFold(strings.TrimSpace(name), BackendSeccompNotify) {
		return fmt.Errorf("tracer backend %q is not a command-run tracer: use --test-cache", name)
	}
	return nil
}

// execImage is an exec'd image as the exec saw it: its identity (device,
// inode, change time, size) and its path with every symlink resolved. On
// eBPF both come from the kernel's exec record (the identity proven equal
// to the hashed descriptor's by execImageBound, the path the kernel's
// d_path); on ptrace from the descriptor the image was hashed through (its
// fstat, and its /proc/self/fd link). path is "" when the exec gave none.
// at is the exec's kernel time (bpf_ktime_get_ns, the clock an open's
// openOrder.ts reads), so an open can be placed before or after the exec that
// put this image in the process; 0 where the backend has no such stamp
// (ptrace).
type execImage struct {
	id   fileIdentity
	path string
	at   uint64
}
