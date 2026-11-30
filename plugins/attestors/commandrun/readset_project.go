// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package commandrun

import (
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/readset"
)

// securityTracers are the tracer names whose record may back a security
// claim. It mirrors judge-api's tracedBuildAllowedTracers (the Pushgate
// allowlist); a tracer outside it is projected as unverified, never security.
var securityTracers = map[string]bool{
	"ebpf":               true,
	"ptrace+seccomp":     true,
	"sandbox-exec+oslog": true,
}

// ProjectReadSet turns what a ptrace, eBPF or darwin trace recorded into the
// same ReadSet a cache-key recorder produces, so one reader handles both.
//
// The tracers record opens, writes, renames, deletes and execs. A trace whose
// coverage.lookups says it also recorded every failed or successful lookup
// (stat, access, readlink) and every directory listing carries them as Probes
// and Listings, and the set does not add the matching gap. Anything else (an
// older trace, darwin, a tracer that lost a lookup) records none, so Probes
// and Listings stay empty and the set carries probes-unobserved and
// listings-unobserved: a cache key built from it must not claim it saw what a
// missing file or a directory scan would have changed. The gaps are the honest
// statement; an empty list would be a false one.
//
// A process admitted on pid heuristics alone (DescentUnproven) may not be
// part of the build, so its activity is left out and counted as a gap.
// A trace with no coverage record is unverified, as is one from a tracer this
// package does not list.
func ProjectReadSet(processes []ProcessInfo, cov *TraceCoverage) readset.ReadSet {
	var obs []readset.Observation
	gaps := map[string]int{}
	// Probes and listings enter the set only for a kind the trace credits: a
	// list from a trace that lost a lookup, or that carries a model this reader
	// cannot interpret, would pass for a whole one.
	var lookups *LookupCoverage
	if cov != nil {
		lookups = cov.Lookups
	}
	probesCredited, listingsCredited := lookups.Credits(LookupKindProbe), lookups.Credits(LookupKindListing)
	for i := range processes {
		p := &processes[i]
		if p.DescentUnproven {
			gaps[readset.GapDescentUnproven]++
			continue
		}
		for path := range p.OpenedFiles {
			obs = append(obs, readset.Observation{Kind: "open", Syscall: "open", Path: path})
		}
		if p.Program != "" {
			obs = append(obs, readset.Observation{Kind: "exec", Syscall: "execve", Path: p.Program})
		}
		for _, pr := range p.Probes {
			if !probesCredited {
				break
			}
			obs = append(obs, readset.Observation{Kind: probeKind(pr.Syscall), Syscall: pr.Syscall, Path: pr.Path, Result: pr.Result, Target: pr.Target, Mode: pr.Mode})
		}
		for _, l := range p.Listings {
			if !listingsCredited {
				break
			}
			obs = append(obs, readset.Observation{Kind: "list", Syscall: "getdents", Path: l.Path, Digest: l.Digest})
		}
		if p.FileOps == nil {
			continue
		}
		for _, w := range p.FileOps.Writes {
			obs = append(obs, readset.Observation{Kind: "open", Syscall: "write", Path: w.Path, Write: true})
		}
		for _, r := range p.FileOps.Renames {
			obs = append(obs,
				readset.Observation{Kind: "open", Syscall: "rename", Path: r.OldPath, Write: true},
				readset.Observation{Kind: "open", Syscall: "rename", Path: r.NewPath, Write: true})
		}
		for _, d := range p.FileOps.Deletes {
			obs = append(obs, readset.Observation{Kind: "open", Syscall: "unlink", Path: d.Path, Write: true})
		}
	}
	recorder, trust := "unknown", readset.TrustUnverified
	switch {
	case cov == nil:
		gaps[readset.GapCoverageMissing]++
	default:
		recorder = cov.Tracer
		if securityTracers[cov.Tracer] {
			trust = readset.TrustSecurity
		}
		for _, g := range cov.Gaps {
			n := int(g.Count) //nolint:gosec // G115: a gap count that overflows int is still positive here
			if n < 1 {
				n = 1
			}
			gaps[g.Kind] += n
		}
		if !cov.Complete && len(cov.Gaps) == 0 {
			gaps[readset.GapCoverageIncomplete]++
		}
	}
	// A kind the trace does not credit is a gap, with the lookups it lost as
	// its count when it lost any.
	for kind, gap := range map[string]string{
		LookupKindProbe:   readset.GapProbesUnobserved,
		LookupKindListing: readset.GapListingsUnobserved,
	} {
		if !lookups.Credits(kind) {
			gaps[gap] = max(1, int(lookupsLost(lookups))) //nolint:gosec // G115: a count that overflows int is still positive here
		}
	}
	rs := readset.Build(recorder, trust, obs, gaps)
	rs.InheritedSeccomp = lookups != nil && lookups.InheritedSeccomp
	return rs
}

func lookupsLost(c *LookupCoverage) uint64 {
	if c == nil {
		return 0
	}
	return c.Lost
}

// probeKind is the read-set kind of a probe syscall name.
func probeKind(syscall string) string {
	switch syscall {
	case "access":
		return "access"
	case "readlink":
		return "readlink"
	}
	return "stat"
}
