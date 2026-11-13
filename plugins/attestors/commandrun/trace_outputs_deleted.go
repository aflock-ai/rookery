// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

package commandrun

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"syscall"

	"github.com/aflock-ai/rookery/attestation"
)

// pathIsGone reports whether the file system says nothing is at p: not found,
// or a component of the path is not a directory. Any other error (permission
// denied, too many links, an I/O error) does not say the file is gone.
func pathIsGone(p string) bool {
	_, err := os.Lstat(osPath(p))
	return err != nil && (errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR))
}

// removedNames is every path the trace saw a process remove or move away:
// the targets of unlink, unlinkat and rmdir, and the old names of renames.
// ptrace and eBPF name them through the kernel (the paths are absolute and
// exit-confirmed), so an ancestor in the set covers what `rm -rf` took with
// it. A relative one is placed under the tracee's working directory.
func removedNames(procs []ProcessInfo, resolve func(string) string) map[string]bool {
	removed := make(map[string]bool)
	for i := range procs {
		if procs[i].DescentUnproven {
			continue
		}
		fo := procs[i].FileOps
		if fo == nil {
			continue
		}
		for _, d := range fo.Deletes {
			if d.Path != "" {
				removed[filepath.Clean(resolve(d.Path))] = true
			}
		}
		for _, r := range fo.Renames {
			if r.OldPath != "" {
				removed[filepath.Clean(resolve(r.OldPath))] = true
			}
		}
	}
	return removed
}

// removalSeen reports whether p, or a directory above it, is in removed.
func removalSeen(removed map[string]bool, p string) bool {
	for q := filepath.Clean(p); ; {
		if removed[q] {
			return true
		}
		up := filepath.Dir(q)
		if up == q {
			return false
		}
		q = up
	}
}

// dropDeleted takes out of out every path the file system finds gone: the
// build created it (or overwrote it) and removed it before the build ended,
// so it is not an output. What it dropped is kept on rc, sorted, for the
// diagnostics: the drop is counted, never silent.
//
// The file system decides, not a name, and not the order of events: a path
// deleted and written again is there and stays, a temp file renamed into
// place is gone under its temp name, and a failed build is judged the same
// way. productsDeletedObserved is the part of the drop whose removal the
// trace also recorded; the rest were gone with no record (a removal by a
// process outside the trace, or an event the backend did not name).
// productsDeletedPreexisting is the part that existed before the command
// ran (the pre-run snapshot of the working directory): a deletion, not a
// product.
func (rc *CommandRun) dropDeleted(out map[string]attestation.CaptureEntry, resolve func(string) string) {
	rc.productsDeleted = rc.productsDeleted[:0]
	rc.productsDeletedObserved, rc.productsDeletedPreexisting = 0, 0
	var removed map[string]bool
	for p := range out {
		if !pathIsGone(p) {
			continue
		}
		if removed == nil {
			removed = removedNames(rc.Processes, resolve)
		}
		delete(out, p)
		rc.productsDeleted = append(rc.productsDeleted, p)
		if removalSeen(removed, p) {
			rc.productsDeletedObserved++
		}
		if _, was := rc.prePaths[osPath(p)]; was {
			rc.productsDeletedPreexisting++
		}
	}
	sort.Strings(rc.productsDeleted)
}
