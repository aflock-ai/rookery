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

// Read order (docs/design/planned/ebpf-unhashed-open-identity.md, step 2).
//
// fanotify's digest bound to an open is of the bytes the open began on. It is
// evidence of what the open read only if nothing wrote the file between the
// hash and the last read through it (forge F0008, #18319). The eBPF tracer
// reports, for every bound open with write intent and every bound open of an
// inode a traced task had opened with write intent, how the open was read and
// when its last reference dropped (ebpf.SecReadOrder). A read cannot outlive
// that release, so an open released before anything wrote the file read the
// bound digest's bytes whole. That is go's build-ID update of a link output:
// read to hash it, closed, then reopened to write the new ID.

// readOrder is the tracer's report on one released open.
type readOrder struct {
	// releaseNs is the kernel time the open's last reference dropped.
	releaseNs uint64
	// read: some task read through the open. other: some task mapped, cloned
	// from or ioctl'd it, which moves bytes with no time to order them by.
	// writeIntent: the open could write.
	read, other, writeIntent bool
}
