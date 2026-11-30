// jade:ring local
// Copyright 2026 The Rookery Contributors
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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/invopop/jsonschema"
)

// Lookups: what a traced process asked about without opening, and what it was
// told when it read a directory (docs/design/planned/tracer-probes-listings.md,
// #18688 section 4.1). Both are additive on the v0.2 process record.

// PathProbe is one lookup of a name: stat, lstat, fstatat, statx, access,
// faccessat or readlink. Path is the name the build gave, made absolute with
// no symlink followed and no ".." collapsed (lexicalAtPath). Result is "ok"
// when the kernel answered, else the errno it returned ("ENOENT", "ENOTDIR",
// "EACCES", ...). Size, mtime and inode are not recorded: they are not
// content-stable and a reuse key must not depend on them.
type PathProbe struct {
	Path    string `json:"path"`
	Syscall string `json:"syscall"`
	Result  string `json:"result"`
	// Target is, on a readlink that succeeded, the sha256 of the bytes it
	// returned, read from the tracee's buffer at the exit stop: retargeting a
	// symlink changes the answer and not the result. Absent on every other probe.
	Target string `json:"target,omitempty"`
	// Mode is an access probe's requested mode: 0 for F_OK, else the R_OK (4),
	// W_OK (2) and X_OK (1) bits. It is on the wire for an access probe only
	// (MarshalJSON), so F_OK writes "mode":0 and every other probe writes none.
	Mode uint8 `json:"-"`
}

// MarshalJSON writes mode for an access probe and for no other.
func (p PathProbe) MarshalJSON() ([]byte, error) {
	type plain PathProbe
	if p.Syscall != "access" {
		return json.Marshal(plain(p))
	}
	return json.Marshal(struct {
		plain
		Mode uint8 `json:"mode"`
	}{plain(p), p.Mode})
}

// JSONSchema describes the wire form, which MarshalJSON writes: the plain fields
// and, for an access probe, a mode of 0 to 7. Schema() is reflected from the Go
// type, whose Mode is not a wire field of its own.
func (PathProbe) JSONSchema() *jsonschema.Schema {
	str := func() *jsonschema.Schema { return &jsonschema.Schema{Type: "string"} }
	props := jsonschema.NewProperties()
	props.Set("path", str())
	props.Set("syscall", str())
	props.Set("result", str())
	props.Set("target", str())
	props.Set("mode", &jsonschema.Schema{Type: "integer", Minimum: json.Number("0"), Maximum: json.Number("7")})
	isAccess := jsonschema.NewProperties()
	isAccess.Set("syscall", &jsonschema.Schema{Const: "access"})
	return &jsonschema.Schema{
		Type:                 "object",
		Properties:           props,
		Required:             []string{"path", "syscall", "result"},
		AdditionalProperties: jsonschema.FalseSchema,
		// An access probe carries its mode.
		If:   &jsonschema.Schema{Properties: isAccess, Required: []string{"syscall"}},
		Then: &jsonschema.Schema{Required: []string{"mode"}},
	}
}

// UnmarshalJSON reads mode back for an access probe.
func (p *PathProbe) UnmarshalJSON(b []byte) error {
	type plain PathProbe
	aux := struct {
		plain
		Mode *uint8 `json:"mode"`
	}{}
	if err := json.Unmarshal(b, &aux); err != nil {
		return err
	}
	*p = PathProbe(aux.plain)
	if aux.Mode != nil {
		p.Mode = *aux.Mode
	}
	// An access probe asks about a mode, and one with no mode is not the F_OK
	// that a missing field would decode as.
	if aux.Syscall == "access" && (aux.Mode == nil || *aux.Mode > 7) {
		return fmt.Errorf("an access probe needs a mode of 0 to 7")
	}
	return nil
}

// DirListing is one directory a process read to its end with getdents.
// Digest is sha256 over the entries the kernel returned in the process's own
// buffers, each as name NUL type LF, sorted by name (listingDigest). It is
// taken from those buffers at syscall exit, never from a later read of the
// directory, so it binds to what the process received.
type DirListing struct {
	Path    string `json:"path"`
	Digest  string `json:"digest"`
	Entries int    `json:"entries"`
}

// Per-process caps. Past one, the record is dropped and counted in
// coverage.lookups.lost, so the trace says it is incomplete and never carries
// a silently truncated list as a whole one.
const (
	maxProbesPerProcess   = 16384
	maxListingsPerProcess = 4096
)

// Probe results.
const (
	ProbeOK = "ok"
)

// Lookup kinds, coverage.lookups.observed. Stable vocabulary.
const (
	LookupKindProbe   = "probe"
	LookupKindListing = "listing"
)

// LookupCoverageModel versions the lookup vocabulary above.
const LookupCoverageModel = 1

// LookupCoverage is coverage.lookups: which kinds of lookup this trace records
// every occurrence of. It is deliberately not a gap in coverage.gaps and not
// part of coverage.complete: a policy that gates builds on those reads the
// same verdict it read before this field existed. ProjectReadSet is the one
// reader. Absent (an older producer, the macOS backends) means unknown, and
// is never read as "none".
type LookupCoverage struct {
	Model    int      `json:"model"`
	Observed []string `json:"observed"`
	// Lost counts lookups that could have been a record and are not: past a
	// cap, a path the tracer could not place or re-read, a directory read that
	// did not reach its end, a descriptor that no longer named the directory.
	Lost     uint64 `json:"lost"`
	Complete bool   `json:"complete"`
	// InheritedSeccomp: the command started under a seccomp filter (a container
	// runtime's profile, a CI sandbox). A filter answers from the syscall number
	// and its arguments and never from what the filesystem holds, so it cannot
	// make a record stale, and it is part of the environment a rerun shares; but a
	// probe it answered is the filter's answer and not the filesystem's, so the
	// coverage says it was there and a reader that wants the filesystem's does
	// not credit one.
	InheritedSeccomp bool `json:"inheritedSeccomp,omitempty"`
}

// Credits reports whether c lets a reader treat an empty probes (or listings)
// list as "the command asked about nothing" for kind. It re-checks the model,
// the loss count and the observed kinds rather than trusting Complete, which
// only says both kinds are covered; nil (an older producer) is never credited.
func (c *LookupCoverage) Credits(kind string) bool {
	if c == nil || c.Model != LookupCoverageModel || c.Lost != 0 {
		return false
	}
	for _, k := range c.Observed {
		if k == kind {
			return true
		}
	}
	return false
}

// deriveLookupCoverage states what a backend records: observed is the kinds
// its handlers cover on this architecture and kernel, lost what it counted.
func deriveLookupCoverage(observed []string, lost uint64) *LookupCoverage {
	obs := append([]string{}, observed...)
	sort.Strings(obs)
	c := &LookupCoverage{Model: LookupCoverageModel, Observed: obs, Lost: lost}
	c.Complete = lost == 0 && len(obs) == 2
	return c
}

// listingDigest is the digest DirListing carries: sha256 of each entry's name,
// a NUL and its d_type byte, a LF, IN THE ORDER the kernel returned them. "." and
// ".." are left out (every directory has them). The order is part of what the
// process received: a build that writes a manifest in readdir order (os.listdir,
// an unsorted glob) produces other output for the same names in another order,
// so a digest of the sorted set would hit across them. The cost is that a copy
// of the tree on another filesystem usually misses; a miss is never wrong. The
// same name twice (a directory read while it changes) is a loss, not a listing
// (hasDuplicateEntry), so the order is of a set.
func listingDigest(entries []dirEntry) (string, int) {
	h := sha256.New()
	n := 0
	for _, e := range entries {
		if e.name == "." || e.name == ".." {
			continue
		}
		h.Write([]byte(e.name))
		h.Write([]byte{0, e.typ, '\n'})
		n++
	}
	return hex.EncodeToString(h.Sum(nil)), n
}

// dirEntry is one directory entry as getdents returned it.
type dirEntry struct {
	name string
	typ  byte
}

// parseDirents64 decodes a struct linux_dirent64 buffer: ino u64, off s64,
// reclen u16, type u8, name NUL-terminated. A record that does not fit the
// buffer or has a reclen that cannot hold its header makes ok false: a buffer
// that is not whole is never a partial list.
func parseDirents64(b []byte) (es []dirEntry, ok bool) {
	for len(b) > 0 {
		const hdr = 19
		if len(b) < hdr {
			return nil, false
		}
		reclen := int(b[16]) | int(b[17])<<8
		if reclen < hdr+1 || reclen > len(b) {
			return nil, false
		}
		name := b[hdr:reclen]
		n := 0
		for n < len(name) && name[n] != 0 {
			n++
		}
		if n == len(name) {
			return nil, false // no terminator inside the record
		}
		es = append(es, dirEntry{name: string(name[:n]), typ: b[18]})
		b = b[reclen:]
	}
	return es, true
}

// parseDirentsOld decodes a struct linux_dirent buffer (the legacy getdents on
// x86_64): ino ulong, off ulong, reclen u16, name NUL-terminated, then a pad
// byte and d_type in the record's last byte. word is the size of the ulong.
func parseDirentsOld(b []byte, word int) (es []dirEntry, ok bool) {
	hdr := 2*word + 2
	for len(b) > 0 {
		if len(b) < hdr {
			return nil, false
		}
		reclen := int(b[2*word]) | int(b[2*word+1])<<8
		if reclen < hdr+2 || reclen > len(b) {
			return nil, false
		}
		name := b[hdr : reclen-1]
		n := 0
		for n < len(name) && name[n] != 0 {
			n++
		}
		if n == len(name) {
			return nil, false
		}
		es = append(es, dirEntry{name: string(name[:n]), typ: b[reclen-1]})
		b = b[reclen:]
	}
	return es, true
}

// ptraceLookupsLostTotal is every lookup the ptrace trace could not have
// recorded: the ones its handlers counted lost, the syscall stops it could not
// read, and everything a descendant that ran outside the trace (a CLONE_UNTRACED
// child, one still running when the trace ended) or an io_uring ring did.
func (r *CommandRun) ptraceLookupsLostTotal() uint64 {
	return r.ptraceLookupsLost + r.ptraceSyscallStopsLost + r.ptraceClonesUntraced + r.ptraceDescendantsUnconfirmed + r.ptraceIOUringUntraced
}
