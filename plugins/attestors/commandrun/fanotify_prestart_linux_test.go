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

//go:build linux

package commandrun

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/fanotify"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/internal/hosttracing"
)

// A real traced build under each tracer: the events fanotify reads before the
// build's process group is known (the build's own exec and loader opens,
// always, since c.Start returns only once the exec is done) are placed by the
// sender's group leader's parent. The build's are taken as its own, none is
// left undecided, and the window is measured (#15892).
func TestFanotifyPreStartWindowPlacesTheBuildsOwnEvents(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	if os.Geteuid() != 0 {
		t.Skip("fanotify needs root")
	}
	hosttracing.SkipUnlessIsolated(t) // the run marks whole filesystems (#11877)
	for _, mode := range []string{traceModeNamePtrace, "ebpf"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv(EnvVarTraceMode, mode)
			if mode == "ebpf" {
				skipIfNoEBPFCaps(t)
			}
			t.Setenv(EnvVarFanotify, "1")
			ws := t.TempDir()
			if err := fanotify.Probe(ws); err != nil {
				t.Skipf("fanotify unavailable: %v", err)
			}
			in := filepath.Join(ws, "in.txt")
			if err := os.WriteFile(in, []byte("material\n"), 0o644); err != nil { //nolint:gosec // read by the tracee
				t.Fatal(err)
			}
			actx, err := attestation.NewContext("pre-start", []attestation.Attestor{},
				attestation.WithContext(context.Background()),
				attestation.WithWorkingDir(ws),
				attestation.WithHashes(defaultHashes()),
				attestation.WithCachePatternOptions(attestation.CachePatternOptions{DisableDefaults: true, DisableSystemQuery: true}),
			)
			if err != nil {
				t.Fatal(err)
			}
			rc := New(WithCommand([]string{"/bin/sh", "-c", "cat in.txt > out.txt"}), WithTracing(true), WithSilent(true))
			if err := rc.Attest(actx); err != nil {
				t.Fatalf("attest: %v", err)
			}
			d := rc.Summary.Diagnostics
			t.Logf("pre-start window %d µs, %d events placed, %d the build's, %d undecided", d.FanotifyPreStartWindowMicros,
				d.FanotifyPreStartEvents, d.FanotifyPreStartBuild, d.FanotifyPreStartUndecided)
			if d.FanotifyPreStartWindowMicros == 0 {
				t.Error("the pre-start window was not measured")
			}
			// The build's own exec and loader opens land in the window on
			// every run (c.Start returns only after the exec). They must be
			// placed as the build's: a gate that rejected everything as
			// foreign would leave undecided at 0 too, so that alone proves
			// nothing (Codex, #15895).
			if d.FanotifyPreStartBuild == 0 {
				t.Errorf("no pre-start event was placed as the build's (%d placed in all)", d.FanotifyPreStartEvents)
			}
			if d.FanotifyPreStartUndecided != 0 {
				t.Errorf("%d pre-start events undecided in a plain build", d.FanotifyPreStartUndecided)
			}
			if _, ok := rc.TraceOutputs()[filepath.Join(ws, "out.txt")]; !ok {
				t.Errorf("out.txt is not a product (outputs %v)", rc.TraceOutputs())
			}
		})
	}
}
