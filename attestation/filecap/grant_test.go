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

// jade:ring local

package filecap

import (
	"testing"
)

// traceStart runs what a traced run does under a file-capability start of
// clause: detect, Park, stage 1 (keeping the namespace leave when fanotify
// needs it), stage 2. It returns the first refusal.
func traceStart(t *testing.T, clause string, keep uint64) error {
	t.Helper()
	prm, eff, err := ParseSetcap(clause)
	if err != nil {
		t.Fatal(err)
	}
	_, restore := Simulate(prm, eff, 2)
	defer restore()
	if err := Init(); err != nil {
		return err
	}
	if err := Park(); err != nil {
		return err
	}
	if err := DropAllBut(keep); err != nil {
		return err
	}
	return DropAllBut(0)
}

// The setcap clauses cilock prints and the setup docs give are ones a traced
// run accepts. The two controls are what the docs said before (#25179
// follow-up): =ep is refused at start, and a grant without CAP_SETPCAP cannot
// empty the bounding set before the build.
func TestTheDocumentedGrantIsAccepted(t *testing.T) {
	base := Mask(CapBPF, CapPerfmon, CapSetpcap)
	ns := Mask(CapSysAdmin, CapSysChroot)
	for _, g := range []struct {
		clause     string
		want, keep uint64
	}{{TraceGrant, base, 0}, {TraceGrantFanotify, base | ns, ns}} {
		clause, keep := g.clause, g.keep
		if prm, eff, err := ParseSetcap(clause); err != nil || prm != g.want || eff {
			t.Errorf("setcap %s grants %v (effective %v, %v), want %v permitted only", clause, Names(prm), eff, err, Names(g.want))
		}
		if err := traceStart(t, clause, keep); err != nil {
			t.Errorf("setcap %s: refused: %v", clause, err)
		}
	}
	for _, clause := range []string{
		"cap_bpf,cap_perfmon+ep",
		"cap_bpf,cap_perfmon,cap_sys_admin,cap_sys_chroot+ep",
		"cap_bpf,cap_perfmon=p",
	} {
		if err := traceStart(t, clause, 0); err == nil {
			t.Errorf("setcap %s: accepted, want refused", clause)
		}
	}
}

func TestParseSetcap(t *testing.T) {
	prm, eff, err := ParseSetcap("CAP_BPF,cap_perfmon+ep")
	if err != nil || prm != Mask(CapBPF, CapPerfmon) || !eff {
		t.Errorf("= %#x %v %v", prm, eff, err)
	}
	for _, bad := range []string{"", "=p", "cap_bpf", "cap_bpf=e", "cap_bpf-p", "cap_nope=p", "cap_bpf=px"} {
		if _, _, err := ParseSetcap(bad); err == nil {
			t.Errorf("ParseSetcap(%q) accepted", bad)
		}
	}
}
