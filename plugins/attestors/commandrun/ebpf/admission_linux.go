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

//go:build linux

package ebpf

import (
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/cilium/ebpf"
)

// AdmissionCapture reports the attached fork hooks and the admission_stats
// counters summed over CPUs since load. Mode and the hooks never depend on
// the map; a map that could not be read leaves the counters zero and says so
// in CountersUnread, so an unread zero is never taken for a measured one.
func (c *Consumer) AdmissionCapture() AdmissionCapture {
	var a AdmissionCapture
	if c == nil {
		return a
	}
	a.Mode = "legacy"
	if c.lineageForks {
		a.Mode = "lineage"
	}
	a.ForkHooks = append([]string(nil), c.forkHooks...)
	a.TriedAndFailed = append([]string(nil), c.forkHooksFailed...)
	if err := c.readAdmissionStats(&a); err != nil {
		a.CountersUnread = err.Error()
		fmt.Fprintf(os.Stderr, "cilock-ebpf: admission counters not read: %v\n", err)
	}
	return a
}

func (c *Consumer) readAdmissionStats(a *AdmissionCapture) error {
	if c.admissionStats == nil {
		return errors.New(admissionStatsMap + " map unavailable")
	}
	ncpu, err := ebpf.PossibleCPU()
	if err != nil {
		return fmt.Errorf("possible cpu: %w", err)
	}
	per := make([]uint64, ncpu)
	for slot, dst := range map[uint32]*uint64{
		admLineageFail:    &a.LineageFail,
		admForksMarked:    &a.ForksMarked,
		admForksHeuristic: &a.ForksHeuristic,
	} {
		c.mapCmd(func() { err = c.admissionStats.Lookup(&slot, &per) })
		if err != nil {
			return fmt.Errorf("lookup %s[%d]: %w", admissionStatsMap, slot, err)
		}
		for _, v := range per {
			*dst += v
		}
	}
	return nil
}

// LineageForks returns how many forks by a lineage task the
// tp_btf/sched_process_fork hook has seen since load (admission_stats
// ForksMarked plus LineageFail), and how many of those children could not be
// given task storage and so carry no lineage mark (LineageFail). The first
// only grows, so two equal reads mean no lineage process was forked between
// them through kernel_clone. It fails when that hook did not attach
// (fentry/wake_up_new_task alone marks lineage but counts nothing) or the map
// cannot be read.
func (c *Consumer) LineageForks() (forks, unmarked uint64, err error) {
	if c == nil || !slices.Contains(c.forkHooks, "tp_btf/sched_process_fork") {
		return 0, 0, errors.New("no counted lineage fork hook (tp_btf/sched_process_fork) attached")
	}
	var a AdmissionCapture
	if err := c.readAdmissionStats(&a); err != nil {
		return 0, 0, err
	}
	return a.ForksMarked + a.LineageFail, a.LineageFail, nil
}
