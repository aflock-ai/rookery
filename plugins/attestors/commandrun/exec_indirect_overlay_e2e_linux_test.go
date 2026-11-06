// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package commandrun

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// A #! script on overlayfs, as every script in a container image is: the
// kernel's exec open of the script passes security_file_open twice, for the
// overlay file and for the backing file on the real layer. Both landed in the
// exec-open ring, so the script was never the first exec open before the
// interpreter and its digest was withheld: on cilock 4.9.0 every #! exec in a
// docker build (pip, npm, bundle, mvn) counted execs-undigested, which the
// matcher reads as H2a and which withholds every affected verdict of the build
// (lane trdrift, spot r7a 6.18: pip, /usr/bin/env and direct #! scripts on
// overlay all undigested; the same script outside the container digested).
func TestEBPF_E2E_OverlayScriptExecIsDigested(t *testing.T) {
	if testing.Short() || os.Getenv(execIndirectHelperEnv) != "" {
		t.Skip("e2e test")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)
	root := t.TempDir()
	lower, upper, work, merged := filepath.Join(root, "lower"), filepath.Join(root, "upper"), filepath.Join(root, "work"), filepath.Join(root, "merged")
	for _, d := range []string{lower, upper, work, merged} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := unix.Mount("overlay", merged, "overlay", 0, "lowerdir="+lower+",upperdir="+upper+",workdir="+work); err != nil {
		t.Skipf("cannot mount overlayfs here: %v", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(merged, unix.MNT_DETACH) })
	execIndirectScriptStrict(t, merged)
}

// execIndirectScriptStrict runs the "script" exec of execIndirectScriptIn in
// dir and requires the script's digest: no withheld-and-counted outcome is
// accepted, since on overlayfs the identity is there to be had.
func execIndirectScriptStrict(t *testing.T, dir string) {
	script := filepath.Join(dir, "indirect.sh")
	body := "#!/bin/sh\nexit 0\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv(execIndirectHelperEnv, "script:"+script)
	rc := runUnderEBPFRun(t, []string{os.Args[0], "-test.run=^TestExecIndirectHelper$", "-test.count=1"})
	for i := range rc.Processes {
		p := &rc.Processes[i]
		if p.Program != script {
			continue
		}
		if p.ProgramDigest == nil {
			undigested := uint64(0)
			if rc.Summary != nil {
				undigested = rc.Summary.Diagnostics.ExecsUndigested
			}
			t.Fatalf("overlay #! script exec recorded with no digest (execsUndigested %d, from entry %v)", undigested, p.execFromEntry)
		}
		if got, want := firstHex(p.ProgramDigest), sha256Hex(t, []byte(body)); got != want {
			t.Fatalf("script ProgramDigest = %s, want the script's %s", got, want)
		}
		return
	}
	t.Fatal("the script exec is in no process record")
}
