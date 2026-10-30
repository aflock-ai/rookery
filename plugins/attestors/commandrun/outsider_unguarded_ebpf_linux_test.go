// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

//go:build linux

package commandrun

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// prodres t3 and the ebpfF harness's P10: the build writes f and exits; a
// process outside the trace then appends to f, or truncates it by path. The
// inode keeps its dev, ino and generation, so the write-by-identity check
// passes and f is signed as the build's product with the outsider's bytes.
// Until something excludes the outside writer (the born ledger, a lease
// bracket), every product proven that way carries
// products-outsider-unguarded.
func TestTraceOutputs_OutsiderWriteAfterTheBuildIsUnguarded(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)
	for _, c := range []struct {
		name    string
		outside func(p string) error
	}{
		{"append", func(p string) error {
			f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
			if err != nil {
				return err
			}
			if _, err := f.WriteString(" and the outsider's"); err != nil {
				_ = f.Close()
				return err
			}
			return f.Close()
		}},
		{"truncate by path", func(p string) error { return os.Truncate(p, 3) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0o777); err != nil { //nolint:gosec // the tracee may run as SUDO_UID
				t.Fatal(err)
			}
			p := filepath.Join(dir, "tainted")
			rc := runUnderEBPFRun(t, []string{"/bin/sh", "-c", "printf 'the build wrote this' > " + p})
			if err := c.outside(p); err != nil {
				t.Fatal(err)
			}
			now, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			out := rc.TraceOutputs()
			got, ok := out[p]
			if !ok {
				t.Fatalf("the build's output is not a product: %v", out)
			}
			t.Logf("product %s source=%s digest=%v", p, got.Source, got.Digest)
			if want := fmt.Sprintf("%x", sha256.Sum256(now)); got.Digest["sha256"] != want {
				t.Skipf("the product does not carry the outsider's bytes (source %s): nothing unguarded to name", got.Source)
			}
			if rc.Summary == nil || rc.Summary.Coverage == nil {
				t.Fatal("the run left no coverage")
			}
			rc.recordProductsUnproven(nil)
			gaps := gapKinds(rc.Summary.Coverage)
			if _, unverified := gaps[GapProductsUnverified]; unverified {
				return // named unverified: no claim that the bytes are the build's
			}
			if g, ok := gaps[GapProductsOutsiderUnguarded]; !ok || g.Count < 1 {
				t.Fatalf("f is signed with the outsider's bytes and no products gap names it: %+v", rc.Summary.Coverage.Gaps)
			}
		})
	}
}
