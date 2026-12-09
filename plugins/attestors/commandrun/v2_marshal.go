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

// command-run v0.2 wire schema: the interned, _meta-first reshape of the
// v0.1 predicate.
//
// v0.2 carries the SAME semantic content as v0.1 — every process, opened
// file, written digest, fs-verity root, network event, syscall, and the
// summary — but reshapes the wire format so:
//
//  1. Repeated strings (file paths, comms, cmdlines) and digests are
//     interned into top-level arrays; per-process records hold integer
//     ids instead. A `cilock` build's v0.1 attestation has tens of KB of
//     duplicated glibc-header paths spread across 100+ compile workers;
//     v0.2 collapses each to a single table entry.
//
//  2. `_meta` is the FIRST key — agents and operators read a small prefix
//     and learn the document's shape (and the signer's anti-tamper state)
//     without parsing the whole thing.
//
// LOSSLESS FOR EVIDENCE, with a deliberate prune of v0.1 cruft. ToV02 +
// FromV02 round-trip every SECURITY-RELEVANT field — the ones the earlier WIP
// wrongly dropped: the wrapped command's exit code, Stdout/Stderr build logs,
// WrittenDigests (products), FsVerityDigests (kernel Merkle roots), Network
// (egress — the SLSA-L3 hermeticity signal), ProgramDigest, ExeDigest,
// UnhashedOpens, and syscalls. The round-trip is gated by a test; dropping one
// of THOSE is a correctness bug, not an optimization. (Stdout/Stderr can carry
// secrets a build echoes — that is the build's responsibility to avoid; the
// logs are audit-critical and are kept by design.)
//
// v0.2 INTENTIONALLY DROPS two v0.1 fields that are pure liability or noise:
//   - ProcessInfo.Environ (per-process): the raw environment of every traced
//     process, captured from /proc/<pid>/environ and SIGNED + uploaded to
//     Archivista. It has ZERO readers (no policy, link, slsa, or UI consumes
//     it) and routes secrets (CI tokens, cloud keys) straight into the
//     attestation, bypassing the obfuscation the `environment` attestor
//     applies. Dropping it is a security win with no functional loss.
//   - ProcessInfo.SpecBypassIsVuln (per-process): a Spectre-v4 mitigation
//     status scraped from /proc/<pid>/status. Niche kernel telemetry with no
//     consumer — it does not belong in build provenance.

package commandrun

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// V02PredicateType is the in-toto predicate URI for v0.2 attestations.
// Discoverable separately from the v0.1 type so verifiers can route
// envelopes to the correct decoder.
// V02PredicateType is the predicate URI.
//
// ADDITIVE OPTIONAL FIELDS DO NOT BUMP IT, and that is the project's
// convention rather than an omission — it has been asked about repeatedly, so
// the answer lives here instead of in a review thread. Every field added to
// this predicate is `omitempty`, so an older consumer sees exactly the
// document it saw before and a newer one sees more; nothing it previously
// relied on changes meaning. Precedent, both from the repo owner: #7822
// (a71c21c6ae) added the signed `scripts` field and #8232 (5695466244) added
// the exit code and the socket-family vocabulary — both edited this file and
// neither changed this constant.
//
// What WOULD require a new URI: removing a field, renaming one that has
// shipped, or changing what an existing field MEANS. A consumer cannot detect
// those by inspection, which is the whole point of the version. The structural
// guard is TestEverySignedFieldHasASection, which derives the expected set by
// reflection so a field added here but forgotten in the section spec fails the
// build rather than being silently dropped from the signed body.
const V02PredicateType = "https://aflock.ai/attestations/command-run/v0.2"

// V02KeyGuard records the in-process anti-tamper hardening that was in
// effect in the SIGNER (cilock) while the build ran and the signing key was
// live. It is NON-FORGEABILITY evidence carried INSIDE the signed predicate:
// dumpable==false means a same-UID attacker on the build host could not lift
// the signing key out of cilock's memory mid-build (ptrace / process_vm_readv
// / /proc/<pid>/mem / core dump all denied), so the keyless workflow identity
// the build signed with is actually non-forgeable. A verifier/policy can gate
// an SLSA L3 verdict on `_meta.keyGuard.dumpable == false`.
//
// The values are read back from the kernel at attestation time (never
// asserted) and frozen into the signed bytes — a verifier reads them from the
// envelope, it does NOT re-probe (which would read the verifier's process,
// not the signer's).
type V02KeyGuard struct {
	// Applied is true when at least the dumpable protection took effect.
	Applied bool `json:"applied"`
	// Dumpable is the PR_GET_DUMPABLE read-back: FALSE means protected. This is
	// the load-bearing extraction control and the only field the L3 gate asserts.
	Dumpable bool `json:"dumpable"`
	// YamaPtraceScope echoes /proc/sys/kernel/yama/ptrace_scope (-1 if absent).
	YamaPtraceScope int `json:"yamaPtraceScope"`
	// Note carries a short human explanation (e.g. why a layer didn't apply).
	Note string `json:"note,omitempty"`
}

// V02Meta is the leading metadata block of a v0.2 attestation. Agents and
// operators read this first to learn the document's shape — and the signer's
// anti-tamper state — before consuming the rest.
//
// Sections is the byte-offset section index — only populated when the
// document is emitted via MarshalV02WithSections (the two-pass encoder).
// Maps section name → [startByte, endByte] inclusive, relative to the
// predicate body's first byte. Empty when the document is emitted via plain
// json.Marshal.
type V02Meta struct {
	Version string `json:"version"` // "v0.2"
	// WriteColumns names the columns of a coalesced companion's write
	// records; set only on a trace/v0.2 body (trace_v02.go).
	WriteColumns []string `json:"writeColumns,omitempty"`
	// WriteSpanColumns names the columns of each process's writeSpans, and
	// is set only when the trace saw every write channel: without it no
	// process's spans are complete (write_spans.go, rule 2, #18055).
	WriteSpanColumns []string     `json:"writeSpanColumns,omitempty"`
	CaptureMode      string       `json:"captureMode,omitempty"`
	TraceBackend     string       `json:"traceBackend,omitempty"`
	KeyGuard         *V02KeyGuard `json:"keyGuard,omitempty"`
	ChildEnv         *V02ChildEnv `json:"childEnv,omitempty"`
	// ArgvKept records --attestor-command-run-keep-arg (keep_arg.go). Additive
	// under v0.2: absent unless the operator declared a string, so the bytes
	// of every other record are unchanged and an older decoder ignores it
	// (docs/design/commandrun-keep-arg.md, option A).
	ArgvKept *V02ArgvKept `json:"argvKept,omitempty"`
	// Host is the traced run's host context (host_context.go); additive like argvKept.
	Host *V02Host `json:"host,omitempty"`
	// Resources is what the command cost and the machine it ran on
	// (resources.go); additive like host, and written on every run.
	Resources *V02Resources `json:"resources,omitempty"`
	// Trace is set only on a command-run/v0.3 skeleton: the signed pointer to
	// the companion that holds the interned tables and the processes
	// (trace_sidecar.go).
	Trace    *V02TraceRef        `json:"trace,omitempty"`
	Counts   V02MetaCounts       `json:"counts"`
	Sections map[string][2]int64 `json:"sections,omitempty"`
}

// V02MetaCounts surfaces the cardinality of each interned table so agents
// can size their downstream pipelines without parsing the whole document.
type V02MetaCounts struct {
	Processes      int `json:"processes"`
	UniquePaths    int `json:"uniquePaths"`
	UniqueDigests  int `json:"uniqueDigests"`
	UniqueComms    int `json:"uniqueComms"`
	UniqueCmdlines int `json:"uniqueCmdlines,omitempty"`
	Materials      int `json:"materials,omitempty"`
	Intermediates  int `json:"intermediates,omitempty"`
	Products       int `json:"products,omitempty"`
	CacheArtifacts int `json:"cacheArtifacts,omitempty"`
}

// V02DigestEntry is one row in the interned digests[] table. Digests holds
// the full name→hex map (e.g. {"sha256":"…","gitoid:sha256":"…"}) so the
// entry round-trips through cryptoutil.NewDigestSet losslessly for EVERY
// hash type, not just sha256.
type V02DigestEntry struct {
	Digests map[string]string `json:"digests"`
	Src     string            `json:"src,omitempty"`
}

// V02FileRef references a path + digest from the interned tables. Replaces
// v0.1's `map[path]DigestSet` per-process which duplicated every glibc
// header across hundreds of processes. Used for both OpenedFiles (reads)
// and WrittenFiles (write-tap outputs).
//
// Dev and Ino, on an openedFiles entry only, are the file the digest was
// hashed from (ProcessInfo.digestFrom): what a policy needs to tell a write
// to that very inode, under another name, from a write to something else.
// Absent when the tracer observed no identity. The tracer signs what it saw;
// whether the read bytes still matter is the policy's to decide.
type V02FileRef struct {
	PathID   int    `json:"pathId"`
	DigestID int    `json:"digestId"`
	Dev      uint64 `json:"dev,omitempty"`
	Ino      uint64 `json:"ino,omitempty"`
}

// V02FsVerity references an interned path plus the kernel fs-verity Merkle
// root value ("alg:hex"), preserving v0.1's per-path FsVerityDigests.
type V02FsVerity struct {
	PathID int    `json:"pathId"`
	Value  string `json:"value"`
}

// V02UnhashedOpen references an interned path plus the reason the open could
// not be hashed, preserving v0.1's UnhashedOpens (a security-relevant gap a
// verifier must judge).
// V02VersionRead is a VersionRead with its path and digest interned. Both ids
// are required: UnmarshalJSON refuses an entry without them, or with one that
// is null, fractional or negative, rather than reading it as 0, which names
// another path's and another digest's entry.
type V02VersionRead struct {
	PathID   int    `json:"pathId"`
	DigestID int    `json:"digestId"`
	Dev      uint64 `json:"dev,omitempty"`
	Ino      uint64 `json:"ino,omitempty"`
	Gen      uint32 `json:"gen,omitempty"`
	OpenNs   uint64 `json:"openNs,omitempty"`
}

// versionReadFields are V02VersionRead's JSON names, matched exactly:
// encoding/json folds case, so "PathId" beside "pathId" would otherwise pick
// one silently (Codex on #21012).
var versionReadFields = map[string]bool{"pathId": true, "digestId": true, "dev": true, "ino": true, "gen": true, "openNs": true}

// maxVersionReadValue bounds every versionReads number at 2^53-1, the largest
// integer a JSON reader decoding numbers as float64 (pushpolicy) holds
// exactly, so both readers accept and refuse the same entries. Times are
// already since the trace's origin (sinceOrigin), well below it.
const maxVersionReadValue = 1<<53 - 1

// representable is n when every reader of a versionReads entry holds it
// exactly, else 0 (unknown).
func representable(n uint64) uint64 {
	if n > maxVersionReadValue {
		return 0
	}
	return n
}

// strictObject reads one JSON object's members in order, refusing a key not
// spelled exactly as fields names it or given twice: a decode into a map
// keeps the last of two digestIds silently, and encoding/json folds case
// (Codex on #21012). what names the object in an error.
func strictObject(b []byte, fields map[string]bool, what string) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, fmt.Errorf("%s is not an object", what)
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", what, err)
		}
		k, _ := t.(string)
		if !fields[k] {
			return nil, fmt.Errorf("%s: unknown field %q", what, k)
		}
		if _, dup := out[k]; dup {
			return nil, fmt.Errorf("%s: %s given twice", what, k)
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, fmt.Errorf("%s: %s: %w", what, k, err)
		}
		out[k] = v
	}
	if _, err := dec.Token(); err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	return out, nil
}

// wholeField is raw[name] as a whole number of at most bits bits, 0 when
// absent and not required. It takes the numbers a float64 reader
// (pushpolicy) takes, so the two agree: a JSON number, not a string or null,
// whole, non-negative, within the field's width and at most 2^53-1, where
// float64 is exact. 1.0 and 1e0 are 1 here as there (Codex on #21012).
func wholeField(raw map[string]json.RawMessage, name string, required bool, bits int, what string) (uint64, error) {
	n, present := raw[name]
	if !present {
		if required {
			return 0, fmt.Errorf("%s: %s is required", what, name)
		}
		return 0, nil
	}
	lit := bytes.TrimSpace(n)
	if len(lit) == 0 || (lit[0] != '-' && (lit[0] < '0' || lit[0] > '9')) {
		return 0, fmt.Errorf("%s: %s %s is not a number", what, name, n)
	}
	f, err := strconv.ParseFloat(string(lit), 64)
	// The field's own width bounds it too: an id is an int index (31 bits,
	// so it never wraps on a 32-bit int), gen a uint32.
	limit := math.Min(float64(maxVersionReadValue), math.Exp2(float64(bits))-1)
	if err != nil || f < 0 || f != math.Trunc(f) || f > limit {
		return 0, fmt.Errorf("%s: %s %s is not a whole number of at most %d bits (and below 2^53)", what, name, n, bits)
	}
	return uint64(f), nil
}

// UnmarshalJSON decodes a V02VersionRead. It refuses a key not spelled
// exactly as above, a missing pathId or digestId, and any id or identity
// field that is not a bare non-negative integer, rather than reading it as 0,
// which names another path's and another digest's entry.
func (v *V02VersionRead) UnmarshalJSON(b []byte) error {
	raw, err := strictObject(b, versionReadFields, "versionReads entry")
	if err != nil {
		return err
	}
	whole := func(name string, required bool, bits int) (uint64, error) {
		return wholeField(raw, name, required, bits, "versionReads entry")
	}
	var out V02VersionRead
	var pathID, digestID, gen uint64
	if pathID, err = whole("pathId", true, 31); err != nil {
		return err
	}
	if digestID, err = whole("digestId", true, 31); err != nil {
		return err
	}
	if out.Dev, err = whole("dev", false, 64); err != nil {
		return err
	}
	if out.Ino, err = whole("ino", false, 64); err != nil {
		return err
	}
	if gen, err = whole("gen", false, 32); err != nil {
		return err
	}
	if out.OpenNs, err = whole("openNs", false, 64); err != nil {
		return err
	}
	out.PathID, out.DigestID, out.Gen = int(pathID), int(digestID), uint32(gen)
	*v = out
	return nil
}

type V02UnhashedOpen struct {
	PathID int    `json:"pathId"`
	Reason string `json:"reason"`
	// Dev, Ino and Created are UnhashedOpen's: the file the open reached and
	// whether the open created it (eBPF only; absent when unknown).
	Dev     uint64 `json:"dev,omitempty"`
	Ino     uint64 `json:"ino,omitempty"`
	Created bool   `json:"created,omitempty"`
	// Gen and OpenNs are UnhashedOpen's: the open's inode generation, and
	// the kernel time of the earliest open, in nanoseconds since the trace's
	// origin (write_spans.go). Absent when unknown.
	Gen    uint32 `json:"gen,omitempty"`
	OpenNs uint64 `json:"openNs,omitempty"`
	// WriterCredit is UnhashedOpen's: how the born ledger credited a
	// build-written open ("generation" or "number"); absent on any other.
	WriterCredit string `json:"writerCredit,omitempty"`
	// Unread is UnhashedOpen's: every read open the entry stands for was
	// released unread (eBPF only; absent when not proven).
	Unread bool `json:"unread,omitempty"`
}

// V02ReadEvent is one open that reads (ReadEvent) with its path interned.
type V02ReadEvent struct {
	PathID int    `json:"pathId"`
	Seq    uint64 `json:"seq"`
	Dev    uint64 `json:"dev,omitempty"`
	Ino    uint64 `json:"ino,omitempty"`
	Dir    bool   `json:"dir,omitempty"`
	Write  bool   `json:"write,omitempty"`
}

// V02DirCreate is a completed mkdir (DirCreate) with its path interned.
type V02DirCreate struct {
	PathID int    `json:"pathId"`
	Seq    uint64 `json:"seq"`
	Dev    uint64 `json:"dev,omitempty"`
	Ino    uint64 `json:"ino,omitempty"`
}

// V02Process is the slim per-process record. Path-strings, comms, cmdlines,
// and digests that v0.1 stored inline are replaced by indices into the
// interned top-level tables. Single-value ids use -1 to mean "absent"
// (0 is a valid intern id, so omitempty cannot be used for them). Everything
// not worth interning (network, file-ops, syscalls, environ, flags, exit
// code) is carried inline, lossless.
type V02Process struct {
	ProcessID       int `json:"processid"`
	ParentPID       int `json:"parentpid"`
	CommID          int `json:"commId"`
	ExecPathID      int `json:"execPathId"`
	CmdlineID       int `json:"cmdlineId"`
	ProgramDigestID int `json:"programDigestId"`
	ExeDigestID     int `json:"exeDigestId"`
	// ExeDigestSource and ExeDigestDowngradeReason are carried INLINE, not
	// interned: they are short, low-cardinality labels, and interning them
	// would buy nothing while adding a table.
	//
	// They must be carried at all, which is the point. V02Process is what
	// every signed command-run attestation actually contains (Type =
	// V02PredicateType), and it interned ExeDigest with no field for the
	// label — so the producer dropped the label on the way to the wire and a
	// verifier received a bare digest with nothing saying whether it measured
	// the mapped image or a pathname. That is the exact "no way to tell" the
	// label exists to end, so a round-trip test guards it.
	ExeDigestSource    string            `json:"exeDigestSource,omitempty"`
	ExeDigestDowngrade string            `json:"exeDigestDowngrade,omitempty"`
	OpenedFiles        []V02FileRef      `json:"openedFiles,omitempty"`
	WrittenFiles       []V02FileRef      `json:"writtenFiles,omitempty"`
	FsVerity           []V02FsVerity     `json:"fsVerity,omitempty"`
	UnhashedOpens      []V02UnhashedOpen `json:"unhashedOpens,omitempty"`
	// BuildWrittenReads are interned path ids of the reads the eBPF born
	// ledger proved the build's own (ProcessInfo.BuildWrittenReads).
	BuildWrittenReads []int `json:"buildWrittenReads,omitempty"`
	// WriteSpans is ProcessInfo.writeSpans on the wire (write_spans.go).
	WriteSpans []V02WriteSpan `json:"writeSpans,omitempty"`
	// ReadEvents and DirCreates are the ptrace backend's order and identity
	// evidence (ReadEvent, DirCreate). Additive and optional: no version
	// bump, per the V02PredicateType note; absent means not recorded.
	ReadEvents []V02ReadEvent `json:"readEvents,omitempty"`
	DirCreates []V02DirCreate `json:"dirCreates,omitempty"`
	// VersionReads is ProcessInfo.VersionReads on the wire. Additive and
	// optional: absent means none.
	VersionReads []V02VersionRead `json:"versionReads,omitempty"`
	// PycSources and PycSourcesOmitted are ProcessInfo's on the wire
	// (pycsources.go). Additive and optional: absent means none.
	PycSources        []V02PycSource `json:"pycSources,omitempty"`
	PycSourcesOmitted wholeCount     `json:"pycSourcesOmitted,omitempty"`
	// Probes and Listings are ProcessInfo's on the wire, carried inline
	// (lookups.go). Additive and optional: absent means none recorded.
	Probes   []PathProbe  `json:"probes,omitempty"`
	Listings []DirListing `json:"listings,omitempty"`
	// Argv is ProcessInfo.Argv on the wire, inline: the process's argv
	// element by element, joined by one space equal to its cmdlines entry
	// (docs/design/planned/trace-argv-list.md). Additive and optional:
	// absent means the boundaries are not known, and a reader that needs
	// them refuses the process.
	Argv     WireArgv         `json:"argv,omitempty"`
	Network  *NetworkActivity `json:"network,omitempty"`
	FileOps  *FileActivity    `json:"fileOps,omitempty"`
	Syscalls []SyscallEvent   `json:"syscalls,omitempty"`
	ExitCode int              `json:"exitcode,omitempty"`
}

// WireArgv is a process's argv on the wire. It decodes only a list of JSON
// strings: encoding/json would read a null element as "", an empty argument
// the process never received.
type WireArgv []string

// UnmarshalJSON refuses any element that is not a JSON string.
func (a *WireArgv) UnmarshalJSON(b []byte) error {
	var raw []json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return fmt.Errorf("argv: %w", err)
	}
	if raw == nil {
		*a = nil
		return nil
	}
	out := make([]string, len(raw))
	for i, r := range raw {
		if len(r) == 0 || r[0] != '"' {
			return fmt.Errorf("argv element %d is not a string", i)
		}
		if err := json.Unmarshal(r, &out[i]); err != nil {
			return fmt.Errorf("argv element %d: %w", i, err)
		}
	}
	*a = out
	return nil
}

// keysOnce refuses a command-run body in which any object, at any depth,
// names a key twice, compared as Go's decoder matches field names: decoded
// (an escape is its character) and under Unicode simple folding ("ſ" is "s").
// The decoder keeps the last of two such keys, so a second "processes" or
// "versionReads" would replace the first and erase its reads (Codex on
// #21012). pushpolicy refuses the same bytes (RejectDuplicateKeys). Every
// decoder of a body (CommandRun.UnmarshalJSON, decodeTraceBody,
// StreamNormalize) runs it first.
func keysOnce(body []byte) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	var stack []*keyFrame
	for {
		t, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if n := len(stack); n > 0 && stack[n-1].keys != nil && stack[n-1].wantsKey {
			if d, isDelim := t.(json.Delim); isDelim && d == '}' {
				stack = popFrame(stack)
				continue
			}
			k, _ := t.(string)
			fk := foldKey(k)
			// Go's decoder takes any folding of a field name; pushpolicy
			// takes the exact one. These fields must be spelled exactly, so
			// both readers read the same bytes the same way.
			if exact, ok := exactSpellings[fk]; ok && k != exact {
				return fmt.Errorf("key %q is a misspelling of %s", k, exact)
			}
			if stack[n-1].keys[fk] {
				return fmt.Errorf("key %q given twice in one object", k)
			}
			stack[n-1].keys[fk] = true
			stack[n-1].wantsKey = false
			continue
		}
		switch t {
		case json.Delim('{'):
			stack = append(stack, &keyFrame{keys: map[string]bool{}, wantsKey: true})
		case json.Delim('['):
			stack = append(stack, &keyFrame{})
		case json.Delim('}'), json.Delim(']'):
			stack = popFrame(stack)
		default:
			valueDone(stack)
		}
	}
}

// exactSpellings maps each additive process field, under foldKey, to its one
// spelling.
var exactSpellings = func() map[string]string {
	m := map[string]string{}
	for _, k := range []string{"versionReads", "pycSources", "pycSourcesOmitted", "probes", "listings", "argv"} {
		m[foldKey(k)] = k
	}
	return m
}()

// keyFrame is one open object (keys set) or array (keys nil) in keysOnce.
type keyFrame struct {
	keys     map[string]bool
	wantsKey bool
}

// popFrame closes the innermost frame; the value it was is done.
func popFrame(stack []*keyFrame) []*keyFrame {
	stack = stack[:len(stack)-1]
	valueDone(stack)
	return stack
}

// valueDone records that the innermost object's current value has ended, so
// its next token is a key.
func valueDone(stack []*keyFrame) {
	if n := len(stack); n > 0 && stack[n-1].keys != nil {
		stack[n-1].wantsKey = true
	}
}

// foldKey is k under Unicode simple folding: each rune replaced by the least
// rune of its fold orbit, so two keys Go's decoder matches to one field are
// equal here.
func foldKey(k string) string {
	return strings.Map(func(r rune) rune {
		least := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			least = min(least, f)
		}
		return least
	}, k)
}

// processRefs refuses a process whose versionReads entry names a path or
// digest outside the body's tables (either bound), or a digest entry whose
// sha256 is not 64 lowercase hex digits: a
// read with no path or no digest is no read, and is never exposed as one
// (Codex on #21012). It refuses a pycSources entry the same way
// (pycSourceRefs).
func processRefs(vp *V02Process, paths []string, digests []V02DigestEntry) error {
	for _, r := range vp.VersionReads {
		if r.PathID < 0 || r.PathID >= len(paths) || paths[r.PathID] == "" || r.DigestID < 0 || r.DigestID >= len(digests) ||
			!isSHA256Hex(digests[r.DigestID].Digests["sha256"]) {
			return fmt.Errorf("process %d has a versionReads entry naming path %d, digest %d, outside the tables", vp.ProcessID, r.PathID, r.DigestID)
		}
	}
	return pycSourceRefs(vp, paths, digests)
}

// isSHA256Hex reports whether h is a sha256 in lowercase hex: 64 digits.
func isSHA256Hex(h string) bool {
	if len(h) != 64 {
		return false
	}
	for _, c := range h {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// processRefsOf is processRefs for every process of p.
func processRefsOf(p *V02Predicate) error {
	for i := range p.Processes {
		if err := processRefs(&p.Processes[i], p.Paths, p.Digests); err != nil {
			return err
		}
	}
	return nil
}

// V02Predicate is the top-level v0.2 attestation body. Field order in the
// struct matches the JSON output order (Go's encoding/json preserves struct
// field order). _meta MUST be first.
type V02Predicate struct {
	Meta      V02Meta          `json:"_meta"`
	Summary   *TraceSummary    `json:"summary,omitempty"`
	Digests   []V02DigestEntry `json:"digests"`
	Paths     []string         `json:"paths"`
	Comms     []string         `json:"comms"`
	Cmdlines  []string         `json:"cmdlines,omitempty"`
	Processes []V02Process     `json:"processes"`
	// CloseWrites is every close-write the fanotify handler hashed or
	// declined, in or out of the workspace (close_writes.go, #18055).
	CloseWrites []V02CloseWrite `json:"closeWrites,omitempty"`
	Cmd         []string        `json:"cmd,omitempty"`
	// ExitCode is ALWAYS recorded, deliberately without omitempty.
	//
	// omitempty on an int drops ZERO, which is precisely the success case.
	// When this was written it was also the only case that reached this
	// marshaller: a non-zero exit failed the attestor outright and produced no
	// attestation at all. Between the two, the exit status was never written to
	// the wire under ANY outcome. A non-zero exit is now kept and signed as
	// evidence (nonzero_exit_evidence_test.go), so both reach this marshaller.
	//
	// Verified against cilock 3.1.3 before the change: a real successful
	// attestation body carried keys _meta, cmd, comms, digests, paths,
	// processes — and nothing matching exit, status or code anywhere in it.
	//
	// That left every consumer inferring success from the attestation merely
	// EXISTING. Pushgate's policy asked "did the command exit 0?", found no
	// field to answer with, and refused every honest push — in both its rego
	// and its JavaScript evaluator, which agreed with each other and were both
	// wrong. An attestation should state what it observed rather than leave it
	// to be deduced from its own existence.
	ExitCode int `json:"exitcode"`
	// Stdout/Stderr are the wrapped command's captured build logs — kept in
	// v0.2 for audit/debugging. Serialized AFTER the heavy interned tables so
	// an agent reading the _meta prefix isn't forced through them.
	Stdout string `json:"stdout,omitempty"`

	// Scripts carries the resolved script/makefile identities. Included in the
	// signed predicate: a script digest that did not survive marshalling would
	// be evidence the attestor collected and then discarded.
	Scripts []ScriptRef `json:"scripts,omitempty"`
	Stderr  string      `json:"stderr,omitempty"`

	// Program is the program argv[0] started (program_record.go), carried
	// INLINE rather than interned, so a policy reads input.program.digest.sha256
	// directly. Additive: an older decoder ignores the key, and an older
	// producer's bytes decode to nil, which a pin rule must refuse.
	Program *ProgramRef `json:"program,omitempty"`
}

// v02Interner holds the dedup tables shared by ToV02. Each intern* returns an
// index into the corresponding top-level array, or -1 for an empty/absent
// value.
type v02Interner struct {
	p          *V02Predicate
	pathIDs    map[string]int
	commIDs    map[string]int
	cmdlineIDs map[string]int
	digestIDs  map[string]int
	// origin is the trace's CommandRun.traceOriginNs: times leave as
	// nanoseconds since it.
	origin uint64
	// spansComplete is the trace's CommandRun.writeSpansComplete.
	spansComplete bool
}

func newV02Interner(p *V02Predicate) *v02Interner {
	return &v02Interner{
		p:          p,
		pathIDs:    make(map[string]int),
		commIDs:    make(map[string]int),
		cmdlineIDs: make(map[string]int),
		digestIDs:  make(map[string]int),
	}
}

func (in *v02Interner) path(s string) int { return intern(in.pathIDs, &in.p.Paths, s) }

// paths interns a list of paths, sorted so the wire is deterministic.
func (in *v02Interner) paths(ss []string) []int {
	if len(ss) == 0 {
		return nil
	}
	out := make([]int, 0, len(ss))
	for _, s := range slices.Sorted(slices.Values(ss)) {
		out = append(out, in.path(s))
	}
	return out
}
func (in *v02Interner) comm(s string) int    { return intern(in.commIDs, &in.p.Comms, s) }
func (in *v02Interner) cmdline(s string) int { return intern(in.cmdlineIDs, &in.p.Cmdlines, s) }

// intern returns s's index in tbl, appending it on first sight, or -1 for "".
func intern(ids map[string]int, tbl *[]string, s string) int {
	if s == "" {
		return -1
	}
	if id, ok := ids[s]; ok {
		return id
	}
	id := len(*tbl)
	ids[s] = id
	*tbl = append(*tbl, s)
	return id
}

// digest interns a DigestSet by its canonical name-map. Returns -1 for nil,
// empty, or unsupported-hash sets (which cryptoutil cannot round-trip).
func (in *v02Interner) digest(ds cryptoutil.DigestSet) int {
	if len(ds) == 0 {
		return -1
	}
	nm, err := ds.ToNameMap()
	if err != nil || len(nm) == 0 {
		return -1
	}
	key := canonicalDigestKey(nm)
	if id, ok := in.digestIDs[key]; ok {
		return id
	}
	id := len(in.p.Digests)
	in.digestIDs[key] = id
	in.p.Digests = append(in.p.Digests, V02DigestEntry{Digests: nm})
	return id
}

// canonicalDigestKey is the dedup key for a digest name-map: the names sorted
// and joined with their hex values so two identical sets collapse to one
// table entry regardless of Go map iteration order.
func canonicalDigestKey(nm map[string]string) string {
	names := make([]string, 0, len(nm))
	for n := range nm {
		names = append(names, n)
	}
	sort.Strings(names)
	var b bytes.Buffer
	for _, n := range names {
		b.WriteString(n)
		b.WriteByte('=')
		b.WriteString(nm[n])
		b.WriteByte(';')
	}
	return b.String()
}

// fileRefs interns a path→digest map into a path-sorted []V02FileRef so the
// output is deterministic across runs (maps iterate randomly).
func (in *v02Interner) fileRefs(m map[string]cryptoutil.DigestSet) []V02FileRef {
	if len(m) == 0 {
		return nil
	}
	out := make([]V02FileRef, 0, len(m))
	for _, p := range slices.Sorted(maps.Keys(m)) {
		out = append(out, V02FileRef{PathID: in.path(p), DigestID: in.digest(m[p])})
	}
	return out
}

// openedRefs is fileRefs for a process's OpenedFiles, each entry carrying the
// dev and ino its digest was hashed from when digestFrom has them. A number a
// float64 reader cannot hold is left off (representable), never rounded.
func (in *v02Interner) openedRefs(m map[string]cryptoutil.DigestSet, from map[string]fileID) []V02FileRef {
	refs := in.fileRefs(m)
	for i := range refs {
		if id, ok := from[in.p.Paths[refs[i].PathID]]; ok {
			// A pair or nothing: a dev with no ino names no file, and an ino
			// whose dev a reader cannot hold names the wrong one. Zero is
			// "absent" on the wire (omitempty), so a zero dev is left off too
			// rather than read back as an observed device 0.
			if representable(id.dev) == id.dev && representable(id.ino) == id.ino && id.dev != 0 && id.ino != 0 {
				refs[i].Dev, refs[i].Ino = id.dev, id.ino
			}
		}
	}
	return refs
}

// digestFromOf rebuilds ProcessInfo.digestFrom from the identities an
// openedFiles list carries; nil when none does.
func (d v02Deinterner) digestFromOf(refs []V02FileRef) map[string]fileID {
	var out map[string]fileID
	seen := map[string]int{}
	for _, r := range refs {
		seen[d.path(r.PathID)]++
	}
	for _, r := range refs {
		// The encoder's rule, read back: a pair of nonzero numbers a float64
		// reader holds exactly, or no identity. A path listed twice (the
		// encoder writes one entry per path) gets none: which digest the
		// identity belongs to is not known.
		if r.Dev == 0 || r.Ino == 0 || representable(r.Dev) != r.Dev || representable(r.Ino) != r.Ino {
			continue
		}
		if path := d.path(r.PathID); path != "" && seen[path] == 1 {
			if out == nil {
				out = map[string]fileID{}
			}
			out[path] = fileID{dev: r.Dev, ino: r.Ino}
		}
	}
	return out
}

// ToV02 converts a v0.1 CommandRun into the v0.2 wire shape, losslessly.
// Re-marshaling the result produces the v0.2 attestation body; FromV02
// reverses it.
func (rc *CommandRun) ToV02() *V02Predicate {
	if rc == nil {
		return nil
	}

	v02 := &V02Predicate{
		Meta:     V02Meta{Version: "v0.2", KeyGuard: rc.keyGuard, ChildEnv: rc.childEnv, ArgvKept: rc.argvKept, Host: rc.host, Resources: rc.resources},
		Cmd:      rc.Cmd,
		ExitCode: rc.ExitCode,
		Stdout:   rc.Stdout,
		Scripts:  rc.Scripts,
		Stderr:   rc.Stderr,
		Summary:  rc.Summary,
		Program:  rc.Program,
	}
	if rc.Summary != nil {
		v02.Meta.CaptureMode = rc.Summary.CaptureMode
		v02.Meta.TraceBackend = rc.Summary.TraceModeDetail
	}

	in := newV02Interner(v02)
	in.origin = rc.traceOriginNs
	in.spansComplete = rc.writeSpansComplete
	if rc.writeSpansComplete {
		v02.Meta.WriteSpanColumns = v02WriteSpanColumns
	}

	v02.Processes = make([]V02Process, 0, len(rc.Processes))
	for i := range rc.Processes {
		v02.Processes = append(v02.Processes, in.process(&rc.Processes[i]))
	}
	v02.CloseWrites = in.closeWrites(rc.closeWrites)

	backfillCounts(v02, rc.Summary, len(v02.Processes))

	return v02
}

// versionReads interns the path and digest of each VersionRead, in order.
func (in *v02Interner) versionReads(vr []VersionRead) []V02VersionRead {
	if len(vr) == 0 {
		return nil
	}
	out := make([]V02VersionRead, 0, len(vr))
	for _, r := range vr {
		// A number past maxVersionReadValue is one a float64 reader cannot
		// hold, and the decoder refuses it: such an identity field is
		// emitted as unknown (absent), never as a value no reader can take
		// back (Codex on #21012).
		out = append(out, V02VersionRead{PathID: in.path(r.Path), DigestID: in.digest(r.Digest),
			Dev: representable(r.Dev), Ino: representable(r.Ino), Gen: r.Gen, OpenNs: representable(r.OpenNs)})
	}
	return out
}

// readEvents interns the path of each ReadEvent, preserving order.
func (in *v02Interner) readEvents(ev []ReadEvent) []V02ReadEvent {
	if len(ev) == 0 {
		return nil
	}
	out := make([]V02ReadEvent, 0, len(ev))
	for _, e := range ev {
		out = append(out, V02ReadEvent{PathID: in.path(e.Path), Seq: e.Seq, Dev: e.Dev, Ino: e.Ino, Dir: e.Dir, Write: e.Write})
	}
	return out
}

// dirCreates interns the path of each DirCreate, preserving order.
func (in *v02Interner) dirCreates(dc []DirCreate) []V02DirCreate {
	if len(dc) == 0 {
		return nil
	}
	out := make([]V02DirCreate, 0, len(dc))
	for _, d := range dc {
		out = append(out, V02DirCreate{PathID: in.path(d.Path), Seq: d.Seq, Dev: d.Dev, Ino: d.Ino})
	}
	return out
}

// fsVerity interns a path→"alg:hex" map into a path-sorted slice.
func (in *v02Interner) fsVerity(m map[string]string) []V02FsVerity {
	if len(m) == 0 {
		return nil
	}
	out := make([]V02FsVerity, 0, len(m))
	for _, p := range slices.Sorted(maps.Keys(m)) {
		out = append(out, V02FsVerity{PathID: in.path(p), Value: m[p]})
	}
	return out
}

// unhashedOpens interns the path of each UnhashedOpen, preserving order.
func (in *v02Interner) unhashedOpens(u []UnhashedOpen) []V02UnhashedOpen {
	if len(u) == 0 {
		return nil
	}
	out := make([]V02UnhashedOpen, 0, len(u))
	for _, e := range u {
		out = append(out, V02UnhashedOpen{PathID: in.path(e.Path), Reason: e.Reason, Dev: e.Dev, Ino: e.Ino, Created: e.Created,
			Gen: e.Gen, OpenNs: openSinceOrigin(e.OpenNs, in.origin), WriterCredit: e.WriterCredit, Unread: e.Unread})
	}
	return out
}

// v02Deinterner resolves interned ids back to their values during FromV02.
type v02Deinterner struct{ p *V02Predicate }

func (d v02Deinterner) path(id int) string { return lookup(d.p.Paths, id) }

// paths is the sorted, non-empty paths the ids name.
func (d v02Deinterner) paths(ids []int) []string {
	var out []string
	for _, id := range ids {
		if s := d.path(id); s != "" {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}
func (d v02Deinterner) comm(id int) string    { return lookup(d.p.Comms, id) }
func (d v02Deinterner) cmdline(id int) string { return lookup(d.p.Cmdlines, id) }

// lookup is tbl[id], or "" for an id outside the table.
func lookup(tbl []string, id int) string {
	if id < 0 || id >= len(tbl) {
		return ""
	}
	return tbl[id]
}

func (d v02Deinterner) digest(id int) cryptoutil.DigestSet {
	if id < 0 || id >= len(d.p.Digests) {
		return nil
	}
	ds, err := cryptoutil.NewDigestSet(d.p.Digests[id].Digests)
	if err != nil || len(ds) == 0 {
		return nil
	}
	return ds
}

func (d v02Deinterner) fileMap(refs []V02FileRef) map[string]cryptoutil.DigestSet {
	return pathMap(d, refs, func(r V02FileRef) (int, cryptoutil.DigestSet) { return r.PathID, d.digest(r.DigestID) })
}

// pathMap rebuilds a path-keyed map from interned refs, skipping refs whose
// path id does not resolve. Empty normalizes to nil so a corrupt/all-invalid
// ref list reconstructs the same nil a clean empty input produced (consistent
// with ToV02 dropping empty maps to a nil slice — see the normalization note
// on FromV02).
func pathMap[R, V any](d v02Deinterner, refs []R, entry func(R) (int, V)) map[string]V {
	if len(refs) == 0 {
		return nil
	}
	out := make(map[string]V, len(refs))
	for _, r := range refs {
		id, v := entry(r)
		path := d.path(id)
		if path == "" {
			continue
		}
		out[path] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// FromV02 reconstructs a CommandRun from the v0.2 wire shape. It is the inverse
// of ToV02 for all CONTENT — digests, paths, network, syscalls, logs — so
// verify-time consumers reading Data() (link, slsa, rego) see the same trace
// the producer recorded.
//
// Normalization: empty and nil maps/slices are treated as equivalent and
// reconstruct as nil. This is not a lossy gap — the v0.2 wire's omitempty
// tags cannot distinguish an empty collection from an absent one in the first
// place, and the Go nil/empty-map distinction has no observable meaning for a
// verifier (len/range/lookup behave identically). Both directions normalize to
// nil so the round-trip is consistent.
//
// A predicate whose versionReads names a path or digest outside its tables is
// refused (nil), the conversion boundary every decoder passes through.
func FromV02(p *V02Predicate) *CommandRun {
	if p == nil || processRefsOf(p) != nil {
		return nil
	}
	rc := New()
	rc.Cmd = p.Cmd
	rc.ExitCode = p.ExitCode
	rc.Stdout = p.Stdout
	rc.Scripts = p.Scripts
	rc.Program = p.Program
	rc.Stderr = p.Stderr
	rc.Summary = p.Summary
	rc.keyGuard = p.Meta.KeyGuard
	rc.childEnv = p.Meta.ChildEnv
	rc.argvKept = p.Meta.ArgvKept
	rc.host = p.Meta.Host
	rc.resources = p.Meta.Resources
	rc.writeSpansComplete = p.Meta.WriteSpanColumns != nil

	de := v02Deinterner{p: p}
	rc.Processes = make([]ProcessInfo, 0, len(p.Processes))
	for i := range p.Processes {
		vp := &p.Processes[i]
		pi := ProcessInfo{
			Program:                  de.path(vp.ExecPathID),
			ProcessID:                vp.ProcessID,
			ParentPID:                vp.ParentPID,
			ProgramDigest:            de.digest(vp.ProgramDigestID),
			Comm:                     de.comm(vp.CommID),
			Cmdline:                  de.cmdline(vp.CmdlineID),
			ExeDigest:                de.digest(vp.ExeDigestID),
			ExeDigestSource:          vp.ExeDigestSource,
			ExeDigestDowngradeReason: vp.ExeDigestDowngrade,
			OpenedFiles:              de.fileMap(vp.OpenedFiles),
			digestFrom:               de.digestFromOf(vp.OpenedFiles),
			WrittenDigests:           de.fileMap(vp.WrittenFiles),
			FsVerityDigests:          de.fsVerityMap(vp.FsVerity),
			UnhashedOpens:            de.unhashedOpens(vp.UnhashedOpens),
			BuildWrittenReads:        de.paths(vp.BuildWrittenReads),
			writeSpans:               writeSpansOf(vp.WriteSpans),
			ReadEvents:               de.readEvents(vp.ReadEvents),
			VersionReads:             de.versionReads(vp.VersionReads),
			PycSources:               de.pycSources(vp.PycSources),
			PycSourcesOmitted:        int(vp.PycSourcesOmitted),
			Probes:                   vp.Probes,
			Listings:                 vp.Listings,
			Argv:                     vp.Argv,
			DirCreates:               de.dirCreates(vp.DirCreates),
			Network:                  vp.Network,
			FileOps:                  vp.FileOps,
			SyscallEvents:            vp.Syscalls,
			ExitCode:                 vp.ExitCode,
		}
		rc.Processes = append(rc.Processes, pi)
	}
	rc.closeWrites = de.closeWrites(p.CloseWrites)
	return rc
}

func (d v02Deinterner) versionReads(refs []V02VersionRead) []VersionRead {
	if len(refs) == 0 {
		return nil
	}
	out := make([]VersionRead, 0, len(refs))
	for _, r := range refs {
		out = append(out, VersionRead{Path: d.path(r.PathID), Digest: d.digest(r.DigestID), Dev: r.Dev, Ino: r.Ino, Gen: r.Gen, OpenNs: r.OpenNs})
	}
	return out
}

func (d v02Deinterner) readEvents(refs []V02ReadEvent) []ReadEvent {
	if len(refs) == 0 {
		return nil
	}
	out := make([]ReadEvent, 0, len(refs))
	for _, r := range refs {
		out = append(out, ReadEvent{Seq: r.Seq, Path: d.path(r.PathID), Dev: r.Dev, Ino: r.Ino, Dir: r.Dir, Write: r.Write})
	}
	return out
}

func (d v02Deinterner) dirCreates(refs []V02DirCreate) []DirCreate {
	if len(refs) == 0 {
		return nil
	}
	out := make([]DirCreate, 0, len(refs))
	for _, r := range refs {
		out = append(out, DirCreate{Seq: r.Seq, Path: d.path(r.PathID), Dev: r.Dev, Ino: r.Ino})
	}
	return out
}

func (d v02Deinterner) fsVerityMap(refs []V02FsVerity) map[string]string {
	return pathMap(d, refs, func(r V02FsVerity) (int, string) { return r.PathID, r.Value })
}

func (d v02Deinterner) unhashedOpens(refs []V02UnhashedOpen) []UnhashedOpen {
	if len(refs) == 0 {
		return nil
	}
	out := make([]UnhashedOpen, 0, len(refs))
	for _, r := range refs {
		out = append(out, UnhashedOpen{Path: d.path(r.PathID), Reason: r.Reason, Dev: r.Dev, Ino: r.Ino, Created: r.Created, Gen: r.Gen, OpenNs: r.OpenNs,
			WriterCredit: r.WriterCredit, Unread: r.Unread})
	}
	return out
}

// MarshalV02WithSections emits the v0.2 predicate body with `_meta.sections`
// populated to exact byte offsets [start, end] for each top-level section.
// The offsets are relative to the predicate body's first byte (the opening
// `{`).
//
// Why two-pass: the offsets in _meta change the byte length of _meta itself
// (more digits = longer meta = shifts every later offset). Iterating to a
// fixpoint is the only way to converge without distortion-via-padding tricks.
// Typical convergence: 2 passes.
func MarshalV02WithSections(p *V02Predicate) ([]byte, *V02Predicate, error) {
	if p == nil {
		return nil, nil, fmt.Errorf("nil predicate")
	}
	return marshalV02Sections(p, p.Processes)
}

// marshalV02Sections is MarshalV02WithSections with the processes section
// given separately, so the coalesced companion can write its own process shape.
func marshalV02Sections(p *V02Predicate, processes any) ([]byte, *V02Predicate, error) {

	type section struct {
		name string
		body []byte
	}
	mkSection := func(name string, v interface{}) (section, error) {
		// A pre-encoded section (the streaming normalizer's processes) is used
		// as is: its elements were each produced by json.Marshal, so the
		// compact-and-escape pass json.Marshal would run over a RawMessage is
		// the identity, and skipping it saves a copy of an 89 MB section.
		if raw, ok := v.(json.RawMessage); ok {
			return section{name: name, body: raw}, nil
		}
		b, err := json.Marshal(v)
		if err != nil {
			return section{}, fmt.Errorf("marshal %s: %w", name, err)
		}
		return section{name: name, body: b}, nil
	}
	type sectionSpec struct {
		name     string
		val      interface{}
		included bool
	}
	// NOTE: the section encoder emits ONLY the sections listed here — any
	// top-level V02Predicate field missing from this list is silently dropped
	// from the signed body.
	//
	// THIS IS THE PRODUCTION PATH. MarshalJSON calls it, so these inclusion
	// gates — not the struct tags — decide what a verifier actually receives.
	// Removing `omitempty` from V02Predicate.ExitCode did NOT change the wire,
	// because the gate below mirrored it and was left behind. The result was
	// worse than the original bug: the exit code was still absent, and a policy
	// that had learned to DENY an absent exit code then refused every honest
	// push. A struct-tag change here is not a fix until this list agrees.
	specs := []sectionSpec{
		{"summary", p.Summary, p.Summary != nil},
		{"scripts", p.Scripts, len(p.Scripts) > 0},
		{"program", p.Program, p.Program != nil},
		{"digests", p.Digests, true},
		{"paths", p.Paths, true},
		{"comms", p.Comms, true},
		{"cmdlines", p.Cmdlines, len(p.Cmdlines) > 0},
		{"processes", processes, true},
		{"closeWrites", p.CloseWrites, len(p.CloseWrites) > 0},
		{"cmd", p.Cmd, len(p.Cmd) > 0},
		// ALWAYS emitted, including zero. Zero was once the only value that
		// reached here (a non-zero exit produced no attestation; it is now
		// signed as evidence), so gating on non-zero meant the field never
		// shipped under ANY outcome, and every consumer was left inferring
		// success from the attestation merely existing. Stating what was
		// observed is the entire point of an attestation.
		{"exitcode", p.ExitCode, true},
		{"stdout", p.Stdout, p.Stdout != ""},
		{"stderr", p.Stderr, p.Stderr != ""},
	}
	sections := make([]section, 0, len(specs))
	for _, s := range specs {
		if !s.included {
			continue
		}
		sec, err := mkSection(s.name, s.val)
		if err != nil {
			return nil, nil, err
		}
		sections = append(sections, sec)
	}

	const maxIter = 8
	prevMetaLen := -1
	var metaBytes []byte
	var offsets map[string][2]int64

	for iter := 0; iter < maxIter; iter++ {
		guess := prevMetaLen
		if guess < 0 {
			p.Meta.Sections = nil
			tmp, err := json.Marshal(p.Meta)
			if err != nil {
				return nil, nil, fmt.Errorf("seed marshal _meta: %w", err)
			}
			guess = len(tmp)
		}

		// Layout: {"_meta":<meta>,"<sec1>":<sec1Body>,...}
		offsets = make(map[string][2]int64, len(sections))
		cursor := int64(len(`{"_meta":`)) + int64(guess) // end of meta
		for _, s := range sections {
			cursor += int64(len(s.name)) + 4 // ,"":
			start := cursor
			cursor += int64(len(s.body))
			end := cursor - 1
			offsets[s.name] = [2]int64{start, end}
		}

		p.Meta.Sections = offsets
		mb, err := json.Marshal(p.Meta)
		if err != nil {
			return nil, nil, fmt.Errorf("marshal _meta with offsets: %w", err)
		}
		if len(mb) == guess {
			metaBytes = mb
			break
		}
		prevMetaLen = len(mb)
	}
	if metaBytes == nil {
		return nil, nil, fmt.Errorf("two-pass encoder failed to converge after %d iterations", maxIter)
	}

	total := len(metaBytes) + 32
	for _, s := range sections {
		total += len(s.name) + len(s.body) + 5
	}
	var out bytes.Buffer
	out.Grow(total)
	out.WriteString(`{"_meta":`)
	out.Write(metaBytes)
	for _, s := range sections {
		out.WriteString(`,"`)
		out.WriteString(s.name)
		out.WriteString(`":`)
		out.Write(s.body)
	}
	out.WriteByte('}')

	final := out.Bytes()
	for _, s := range sections {
		off := offsets[s.name]
		got := final[off[0] : off[1]+1]
		if !bytes.Equal(got, s.body) {
			return nil, nil, fmt.Errorf("internal: section %s offsets %v don't point at the section body "+
				"(got %d bytes, want %d)", s.name, off, len(got), len(s.body))
		}
	}

	return final, p, nil
}

// process interns one traced process into the wire shape. The interner keeps
// its tables across calls, so ids depend on the order processes are fed in;
// ToV02 and the streaming normalizer (normalize_stream.go) both go through it.
func (in *v02Interner) process(p *ProcessInfo) V02Process {
	return V02Process{
		ProcessID:          p.ProcessID,
		ParentPID:          p.ParentPID,
		CommID:             in.comm(p.Comm),
		ExecPathID:         in.path(p.Program),
		CmdlineID:          in.cmdline(p.Cmdline),
		ProgramDigestID:    in.digest(p.ProgramDigest),
		ExeDigestID:        in.digest(p.ExeDigest),
		ExeDigestSource:    p.ExeDigestSource,
		ExeDigestDowngrade: p.ExeDigestDowngradeReason,
		OpenedFiles:        in.openedRefs(p.OpenedFiles, p.digestFrom),
		WrittenFiles:       in.fileRefs(p.WrittenDigests),
		FsVerity:           in.fsVerity(p.FsVerityDigests),
		UnhashedOpens:      in.unhashedOpens(p.UnhashedOpens),
		BuildWrittenReads:  in.paths(p.BuildWrittenReads),
		WriteSpans:         v02WriteSpans(p, in.origin, in.spansComplete),
		ReadEvents:         in.readEvents(p.ReadEvents),
		VersionReads:       in.versionReads(p.VersionReads),
		PycSources:         in.pycSources(p.PycSources),
		PycSourcesOmitted:  wholeCount(p.PycSourcesOmitted),
		Probes:             p.Probes,
		Listings:           p.Listings,
		Argv:               p.Argv,
		DirCreates:         in.dirCreates(p.DirCreates),
		Network:            p.Network,
		FileOps:            p.FileOps,
		Syscalls:           p.SyscallEvents,
		ExitCode:           p.ExitCode,
	}
}

// backfillCounts fills _meta.counts once the tables are final.
func backfillCounts(v02 *V02Predicate, sum *TraceSummary, processes int) {
	v02.Meta.Counts.Processes = processes
	v02.Meta.Counts.UniquePaths = len(v02.Paths)
	v02.Meta.Counts.UniqueDigests = len(v02.Digests)
	v02.Meta.Counts.UniqueComms = len(v02.Comms)
	v02.Meta.Counts.UniqueCmdlines = len(v02.Cmdlines)
	if sum != nil {
		v02.Meta.Counts.Materials = sum.Totals.Materials
		v02.Meta.Counts.Intermediates = sum.Totals.Intermediates
		v02.Meta.Counts.Products = sum.Totals.Products
		v02.Meta.Counts.CacheArtifacts = sum.Totals.CacheArtifacts
	}

}
