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
// The tracers record opens, writes, renames, deletes and execs. They record
// no failed lookups (stat, access, readlink of a missing path) and no
// directory listings, so Probes and Listings stay empty and the set carries
// probes-unobserved and listings-unobserved. That makes Complete() false for
// every projection: a cache key built from one must not claim it saw what a
// missing file or a directory scan would have changed. The gaps are the
// honest statement; an empty list would be a false one.
//
// A process admitted on pid heuristics alone (DescentUnproven) may not be
// part of the build, so its activity is left out and counted as a gap.
// A trace with no coverage record is unverified, as is one from a tracer this
// package does not list.
func ProjectReadSet(processes []ProcessInfo, cov *TraceCoverage) readset.ReadSet {
	var obs []readset.Observation
	gaps := map[string]int{readset.GapProbesUnobserved: 1, readset.GapListingsUnobserved: 1}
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
	return readset.Build(recorder, trust, obs, gaps)
}
