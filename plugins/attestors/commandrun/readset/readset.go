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

// Package readset is the recorder interface behind the test cache's observed
// key: what a command read, probed, listed, executed and wrote, plus the trust
// class of whoever saw it. It is not command-run evidence. A recorder here is
// "cache-key" grade at best; only a security tracer's own output may say
// "security", and that is not a thing this package can grant.
package readset

import (
	"errors"
	"os/exec"
	"slices"
	"sort"
	"strings"
)

// Trust classes. A policy that judges security evidence requires TrustSecurity.
const (
	TrustCacheKey = "cache-key"
	TrustSecurity = "security"
	// TrustUnverified is a projection of a trace whose tracer is not one this
	// package knows, or that carries no coverage record. It is never security.
	TrustUnverified = "unverified"
)

// GapNotSecurityGrade is on every cache-key read set, so a consumer that only
// looks for a clean gap list still refuses it.
const GapNotSecurityGrade = "not-security-grade"

// Gap kinds a projection from a command-run trace adds, because those tracers
// never recorded the thing. An empty Probes or Listings list would read as
// "the command made none"; the gap says "not observed".
const (
	GapProbesUnobserved   = "probes-unobserved"
	GapListingsUnobserved = "listings-unobserved"
	GapDescentUnproven    = "descent-unproven"
	GapCoverageMissing    = "coverage-missing"
	GapCoverageIncomplete = "coverage-incomplete"
)

// Recorder names.
const (
	RecorderSeccompNotify = "seccomp-notify"
)

// ErrUnavailable means the recorder cannot run on this host; use the declared key.
var ErrUnavailable = errors.New("readset: recorder unavailable")

// Probe is a path the command asked about without opening it.
type Probe struct {
	Path    string `json:"path"`
	Syscall string `json:"syscall"`
	// Result is what the kernel answered: "ok" or an errno name ("ENOENT").
	// Empty from a recorder that sees only the entry (seccomp-notify).
	Result string `json:"result,omitempty"`
	// Target is a successful readlink's digest of the bytes it returned.
	Target string `json:"target,omitempty"`
	// Mode is an access probe's requested mode (0 is F_OK, then R_OK 4, W_OK 2,
	// X_OK 1). F_OK and X_OK of one name are different questions. Only the trace
	// projection records it: the seccomp-notify recorder (Recorder
	// "seccomp-notify") does not read the mode argument, so its access probes
	// carry 0 and say nothing about which question was asked; that recorder is
	// cache-key grade and says so in Trust.
	Mode uint8 `json:"mode,omitempty"`
}

// ListingDigest binds a listed directory to what the command received:
// sha256 over the names and types getdents returned (commandrun lookups.go).
// Only the trace projection fills it; seccomp-notify lists paths alone.
type ListingDigest struct {
	Path   string `json:"path"`
	Digest string `json:"digest"`
}

// Gap is one thing the recorder knows it did not see, with how often.
type Gap struct {
	Kind  string `json:"kind"`
	Count int    `json:"count"`
}

// ReadSet is what the recorder saw, sorted so equal runs give equal sets.
type ReadSet struct {
	Recorder string   `json:"recorder"`
	Trust    string   `json:"trust"`
	Reads    []string `json:"reads"`
	Writes   []string `json:"writes"`
	Probes   []Probe  `json:"probes"`
	Listings []string `json:"listings"`
	// ListingDigests is one entry per directory the tracer saw read to its
	// end, from the buffers the process received. Absent from a recorder that
	// records no digest.
	ListingDigests []ListingDigest `json:"listingDigests,omitempty"`
	Execs          []string        `json:"execs"`
	Gaps           []Gap           `json:"gaps"`
	// InheritedSeccomp: the traced command began under a seccomp filter, so a
	// probe in this set may be the filter's answer (EPERM for statx) and not the
	// filesystem's. A reader that needs the filesystem's must not credit a probe
	// from a set that carries it; a cache key may, as a filter answers from the
	// call and never from the filesystem.
	InheritedSeccomp bool `json:"inheritedSeccomp,omitempty"`
}

// Complete is readSetComplete: no gap other than the standing not-security-grade
// one. The test cache serves an entry on it; it never means coverage.complete,
// and an unknown gap kind counts against it.
func (r ReadSet) Complete() bool {
	for _, g := range r.Gaps {
		if g.Kind != GapNotSecurityGrade {
			return false
		}
	}
	return true
}

// Recorder observes one command. It replaces c.Start and c.Wait, so the caller
// calls neither.
type Recorder interface {
	Name() string
	// Available says whether this host can record, and if not why (a reason, so
	// the caller falls back to the declared key rather than guessing).
	Available() (ok bool, why string)
	// Start starts c under the recorder.
	Start(c *exec.Cmd) error
	// Wait waits for c and the recorder's queue. The error is c's, as c.Wait
	// returns it; what the recorder could not see is in the read set's gaps.
	Wait() (ReadSet, error)
}

// Observation is one request a recorder saw, in neutral terms.
type Observation struct {
	Kind    string // open, stat, access, readlink, xattr, chdir, list, exec
	Syscall string
	Path    string
	Write   bool
	// Result is a probe's outcome and Digest a listing's, when the recorder has them.
	Result string
	Digest string
	// Target is a successful readlink's digest of the bytes it returned.
	Target string
	// Mode is an access probe's requested mode.
	Mode uint8
}

// Build sorts observations into a ReadSet of the given trust class. Cache-key
// recorders always carry GapNotSecurityGrade, whatever else they saw. An
// observation of a kind this package does not know is a gap, never dropped.
func Build(recorder, trust string, obs []Observation, gaps map[string]int) ReadSet {
	rs := ReadSet{Recorder: recorder, Trust: trust, Reads: []string{}, Writes: []string{}, Probes: []Probe{}, Listings: []string{}, Execs: []string{}}
	all := map[string]int{}
	for k, n := range gaps {
		all[k] += n
	}
	if trust != TrustSecurity {
		all[GapNotSecurityGrade]++
	}
	for _, o := range obs {
		switch o.Kind {
		case "open":
			if o.Write {
				rs.Writes = append(rs.Writes, o.Path)
			} else {
				rs.Reads = append(rs.Reads, o.Path)
			}
		case "stat", "access", "readlink", "xattr", "chdir":
			rs.Probes = append(rs.Probes, Probe{Path: o.Path, Syscall: o.Syscall, Result: o.Result, Target: o.Target, Mode: o.Mode})
		case "list":
			rs.Listings = append(rs.Listings, o.Path)
			if o.Digest != "" {
				rs.ListingDigests = append(rs.ListingDigests, ListingDigest{Path: o.Path, Digest: o.Digest})
			}
		case "exec":
			rs.Execs = append(rs.Execs, o.Path)
		default:
			all["unknown-observation-kind"]++
		}
	}
	for _, l := range []*[]string{&rs.Reads, &rs.Writes, &rs.Listings, &rs.Execs} {
		sort.Strings(*l)
		*l = slices.Compact(*l)
	}
	slices.SortFunc(rs.Probes, func(a, b Probe) int {
		if a.Path != b.Path {
			if a.Path < b.Path {
				return -1
			}
			return 1
		}
		if a.Syscall != b.Syscall {
			if a.Syscall < b.Syscall {
				return -1
			}
			return 1
		}
		if a.Result != b.Result {
			return strings.Compare(a.Result, b.Result)
		}
		if a.Target != b.Target {
			return strings.Compare(a.Target, b.Target)
		}
		return int(a.Mode) - int(b.Mode)
	})
	rs.Probes = slices.Compact(rs.Probes)
	slices.SortFunc(rs.ListingDigests, func(a, b ListingDigest) int {
		if a.Path != b.Path {
			return strings.Compare(a.Path, b.Path)
		}
		return strings.Compare(a.Digest, b.Digest)
	})
	rs.ListingDigests = slices.Compact(rs.ListingDigests)
	rs.Gaps = []Gap{}
	for k, n := range all {
		rs.Gaps = append(rs.Gaps, Gap{Kind: k, Count: n})
	}
	slices.SortFunc(rs.Gaps, func(a, b Gap) int {
		if a.Kind < b.Kind {
			return -1
		} else if a.Kind > b.Kind {
			return 1
		}
		return 0
	})
	return rs
}
