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

//go:build linux

package ebpf

import (
	"errors"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// failHook is a Privileged that refuses before running its callback, as a
// thread whose capabilities could not be raised.
func failHook(t *testing.T) {
	t.Helper()
	prev := Privileged
	Privileged = func(func() error) error { return errors.New("raise refused") }
	t.Cleanup(func() { Privileged = prev })
}

// A refused hook neither hangs the parallel attach nor reads as an attach:
// every program gets the hook's error and no link.
func TestPreattachTracingReportsAFailedHook(t *testing.T) {
	failHook(t)
	orig := attachTracingLink
	t.Cleanup(func() { attachTracingLink = orig })
	attachTracingLink = func(*ebpf.Program) (link.Link, error) {
		t.Error("attach ran although the hook refused")
		return nil, nil
	}
	progs := []*ebpf.Program{{}, {}, {}}
	done := make(chan map[*ebpf.Program]tracingResult, 1)
	go func() { done <- preattachTracing(progs) }()
	select {
	case got := <-done:
		for i, p := range progs {
			if r := got[p]; r.err == nil || r.l != nil {
				t.Errorf("program %d: %v, %v; want the hook's error", i, r.l, r.err)
			}
		}
	case <-time.After(10 * time.Second):
		t.Fatal("preattachTracing hung after the hook refused")
	}
}

// A refused hook still answers both kallsyms prefetches, with 0 (not found).
func TestLoadPrefetchAnswersAfterAFailedHook(t *testing.T) {
	failHook(t)
	p := startLoadPrefetch()
	done := make(chan [2]uint64, 1)
	go func() { done <- [2]uint64{p.MountLockAddr(), p.SimpleDnameAddr()} }()
	select {
	case got := <-done:
		if got != [2]uint64{} {
			t.Fatalf("addresses %x after the hook refused, want 0", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the kallsyms prefetch never answered after the hook refused")
	}
}
