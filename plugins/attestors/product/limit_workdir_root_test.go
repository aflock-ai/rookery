// jade:ring local
// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

package product

import "testing"

// Trimming every trailing slash turned "/" into "", the walk-mode sentinel, so holdingWorkdir skipped its
// protection for a traced build started at the filesystem root.
func TestLimitWorkdir_KeepsTheFilesystemRoot(t *testing.T) {
	cases := []struct{ abs, want string }{
		{"", ""},
		{"/", "/"},
		{"/home/runner/work/app/app", "/home/runner/work/app/app"},
		{"/home/runner/work/app/app/", "/home/runner/work/app/app"},
	}
	for _, tc := range cases {
		a := New()
		a.traceAbsWorkdir = tc.abs
		if got := a.limitWorkdir(); got != tc.want {
			t.Errorf("limitWorkdir(%q) = %q, want %q", tc.abs, got, tc.want)
		}
	}
}

func TestHoldingWorkdir_TracedBuildAtRootIsProtected(t *testing.T) {
	a := New()
	a.traceAbsWorkdir = "/"
	if _, held := holdingWorkdir([]contributor{{dir: "/", count: 10}}, a.limitWorkdir()); !held {
		t.Fatal("an exclude of / holds a build started at /, so it must not be offered")
	}
	// A directory that does not contain the root never holds it.
	if _, held := holdingWorkdir([]contributor{{dir: "/usr", count: 10}}, a.limitWorkdir()); held {
		t.Fatal("/usr does not hold /")
	}
}
