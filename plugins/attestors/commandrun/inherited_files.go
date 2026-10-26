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

package commandrun

import (
	"fmt"
	"strings"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// maxInheritedFilesNamed bounds the names a files-inherited gap's detail
// carries; the count is always exact and diagnostics.inheritedFiles lists all.
const maxInheritedFilesNamed = 16

func inheritedFilesDetail(files []string) string {
	named := files
	more := ""
	if len(named) > maxInheritedFilesNamed {
		named = named[:maxInheritedFilesNamed]
		more = fmt.Sprintf(", and %d more (diagnostics.inheritedFiles)", len(files)-maxInheritedFilesNamed)
	}
	return "regular files the build inherited open from before the trace; a read or write through such a " +
		"descriptor makes no open, so no tracer and not fanotify records the file as a material or product: " +
		strings.Join(named, ", ") + more
}

// inheritedFileEntry is how inheritedFiles lists one file.
func inheritedFileEntry(path string, fd int, mode string) string {
	return fmt.Sprintf("%s (fd %d, %s)", path, fd, mode)
}

// inheritedRead is a regular file a tracee held open for reading when the
// trace attached, hashed through that descriptor (seedInheritedReads, Linux).
type inheritedRead struct {
	fd   int
	path string
	// readOnly: the descriptor cannot write. A read-write one is seeded as
	// a read too, but a MAP_SHARED write through it makes no syscall the
	// tracer sees, so it stays in the files-inherited gap.
	readOnly bool
	d        cryptoutil.DigestSet
	id       fileIdentity
	idOK     bool
}

// uncoveredInheritedFiles is the files-inherited gap's list: every inherited
// file except the read-only ones a tracer seeded as materials at attach,
// matched by descriptor and name. A read-only descriptor can change nothing,
// and every read through it is of the file the seed hashed, so nothing about
// it is unrecorded. A writable one stays: its writes may be recorded, but
// nothing proves all of them were (ftruncate and MAP_SHARED stores make no
// write syscall).
func uncoveredInheritedFiles(files []string, seeded []inheritedRead) []string {
	covered := make(map[string]bool, len(seeded))
	for _, s := range seeded {
		if s.readOnly {
			covered[inheritedFileEntry(s.path, s.fd, "read")] = true
		}
	}
	var out []string
	for _, f := range files {
		if !covered[f] {
			out = append(out, f)
		}
	}
	return out
}
