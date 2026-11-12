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
	Execs    []string `json:"execs"`
	Gaps     []Gap    `json:"gaps"`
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
			rs.Probes = append(rs.Probes, Probe{Path: o.Path, Syscall: o.Syscall})
		case "list":
			rs.Listings = append(rs.Listings, o.Path)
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
		if a.Syscall < b.Syscall {
			return -1
		} else if a.Syscall > b.Syscall {
			return 1
		}
		return 0
	})
	rs.Probes = slices.Compact(rs.Probes)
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
