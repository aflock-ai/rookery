// jade:ring local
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

package cli

import (
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun"
)

// creditedNetwork is the only coverage.network shape that lets an empty
// connection list read as "no egress": every path of the model, nothing lost.
func creditedNetwork() *commandrun.NetworkCoverage {
	return &commandrun.NetworkCoverage{
		Model:    commandrun.NetworkCoverageModel,
		Observed: commandrun.NetworkCoveragePaths(),
		Complete: true,
	}
}

// linuxTrace is a Linux trace whose processes recorded no connection at all,
// which is what a build that sent through a path the tracer could not see
// looks like: eBPF before #14831 (UDP, IPv6 UDP, raw, packet) and ptrace
// before #14848 (sendmsg, sendmmsg, an unreadable sendto).
func linuxTrace(mode string, cov *commandrun.TraceCoverage) *commandrun.CommandRun {
	cr := commandrun.New(commandrun.WithTracing(true))
	cr.Summary = &commandrun.TraceSummary{CaptureMode: mode, Coverage: cov}
	cr.Processes = []commandrun.ProcessInfo{{ProcessID: 100, Program: "/bin/sh"}}
	return cr
}

// The absence of a record is never a permissive answer: an empty connection
// list credits "no egress" only when coverage.network says the tracer records
// every network path and lost nothing.
func TestEmptyEgressIsNotCreditedWithoutCompleteNetworkCoverage(t *testing.T) {
	for name, cr := range map[string]*commandrun.CommandRun{
		"ebpf, no coverage (older producer)":   linuxTrace("ebpf", nil),
		"ptrace, no coverage (older producer)": linuxTrace("ptrace", nil),
		"ebpf, coverage without network":       linuxTrace("ebpf", &commandrun.TraceCoverage{Tracer: commandrun.TraceBackendEBPF, Complete: true}),
		"ebpf, send only": linuxTrace("ebpf", &commandrun.TraceCoverage{Tracer: commandrun.TraceBackendEBPF,
			Network: &commandrun.NetworkCoverage{Model: commandrun.NetworkCoverageModel, Observed: []string{commandrun.NetworkPathSend}}}),
		"ptrace, nothing observed": linuxTrace("ptrace", &commandrun.TraceCoverage{Tracer: commandrun.TraceBackendPtrace,
			Network: &commandrun.NetworkCoverage{Model: commandrun.NetworkCoverageModel, Observed: []string{}}}),
		"ebpf, ring-buffer drops": linuxTrace("ebpf", &commandrun.TraceCoverage{Tracer: commandrun.TraceBackendEBPF,
			Network: &commandrun.NetworkCoverage{Model: commandrun.NetworkCoverageModel, Observed: commandrun.NetworkCoveragePaths(), Lost: 7, Complete: true}}),
		"ebpf, complete bit set over a missing path": linuxTrace("ebpf", &commandrun.TraceCoverage{Tracer: commandrun.TraceBackendEBPF,
			Network: &commandrun.NetworkCoverage{Model: commandrun.NetworkCoverageModel, Observed: []string{commandrun.NetworkPathSend}, Complete: true}}),
		"ebpf, a model this cilock does not know": linuxTrace("ebpf", &commandrun.TraceCoverage{Tracer: commandrun.TraceBackendEBPF,
			Network: &commandrun.NetworkCoverage{Model: commandrun.NetworkCoverageModel + 1, Observed: commandrun.NetworkCoveragePaths(), Complete: true}}),
	} {
		t.Run(name, func(t *testing.T) {
			s := &options.RunSummary{}
			stampNetworkObservation(s, []attestation.Attestor{cr})
			if s.Tracing == "" {
				t.Fatal("a captured trace must publish a capture mode, or the verdict below is vacuous")
			}
			if s.NoExternalNetworkEgressObserved {
				t.Fatalf("no external egress credited from a trace whose network coverage is %+v", cr.Summary.Coverage)
			}
		})
	}
}

// The one shape that is credited: complete network coverage, nothing lost,
// and no connection. Without this the guard above could pass by refusing
// everything.
func TestEmptyEgressIsCreditedWithCompleteNetworkCoverage(t *testing.T) {
	cr := linuxTrace("ebpf", &commandrun.TraceCoverage{Tracer: commandrun.TraceBackendEBPF, Network: creditedNetwork()})
	s := &options.RunSummary{}
	stampNetworkObservation(s, []attestation.Attestor{cr})
	if !s.NoExternalNetworkEgressObserved {
		t.Fatalf("complete network coverage and no connection must be credited; egress=%v", s.NetworkEgress)
	}
}

// Complete coverage never hides a record: a send that was recorded still
// breaks the claim, whatever the coverage says.
func TestRecordedSendBreaksTheClaimUnderCompleteCoverage(t *testing.T) {
	for name, conn := range map[string]commandrun.NetworkConnection{
		"sendmsg to ipv6 udp": {Syscall: "sendto", Family: commandrun.FamilyIPv6, Address: "2001:db8::1", Port: 9999, FD: commandrun.FDNotObservable},
		"raw socket":          {Syscall: "sendto", Family: commandrun.FamilyIPv4, Address: "192.0.2.2", FD: commandrun.FDNotObservable},
		"unreadable sendto":   commandrun.UnobservedConnection("sendto", commandrun.FDNotObservable),
	} {
		t.Run(name, func(t *testing.T) {
			cr := linuxTrace("ebpf", &commandrun.TraceCoverage{Tracer: commandrun.TraceBackendEBPF, Network: creditedNetwork()})
			cr.Processes = connectsTo(conn)
			s := &options.RunSummary{}
			stampNetworkObservation(s, []attestation.Attestor{cr})
			if s.NoExternalNetworkEgressObserved {
				t.Fatalf("a recorded %s was credited as no egress", name)
			}
		})
	}
}
