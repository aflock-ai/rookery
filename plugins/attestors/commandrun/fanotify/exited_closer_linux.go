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

package fanotify

import (
	"fmt"
	"os"
	"syscall"
)

// ExitedClose is a close-write the handler read after its closer had exited,
// so getpgid could not say whose it was. Path is "" when the event's fd would
// not resolve; Dev and Ino are zero when it would not stat. Such a close is
// still held, so it is counted, but it can never be attributed.
type ExitedClose struct {
	Path     string
	Pid      int
	Dev, Ino uint64
	id       fileID
	// Seq is the close's read sequence: its place in the order the handler
	// read events from the kernel's queue, which is the order the kernel
	// queued them (Handler.QueuedThrough).
	Seq uint64
	// unlinked: the file had no name left when the event was read, so Path
	// is "<path> (deleted)", a name no file has (#16383).
	unlinked bool
}

// eventFile is what the handler could learn about an event's file from its
// fd: a path ("" when /proc/self/fd would not resolve), the file identity the
// written set keys on, and the (dev, ino) the close record keys on (zero when
// the fd would not stat).
type eventFile struct {
	path     string
	id       fileID
	dev, ino uint64
	unlinked bool // the fd's file has no link left (st_nlink 0)
}

func readEventFile(fd int32) eventFile {
	var f eventFile
	if p, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd)); err == nil {
		f.path = p
	}
	f.id, _ = fdFileID(fd)
	var st syscall.Stat_t
	if syscall.Fstat(int(fd), &st) == nil {
		k := statInode(&st)
		f.dev, f.ino = k.dev, k.ino
		f.unlinked = st.Nlink == 0
	}
	return f
}

// closeWriteNotShownBuild records a close-write whose closer is not shown to
// be the build's at event time: getpgid failed (pidErr, ESRCH when it has
// exited) or named another group. The file changed either way. A close whose
// closer could not be read is held for AttributeExitedClosers whatever else
// failed, so it always lands in exactly one counted outcome there (decided
// from the close record, or unread) or here (past the cap). Only a close read
// from a live closer outside the group is foreign without a record.
func (h *Handler) closeWriteNotShownBuild(f eventFile, pid int, pidErr error, seq uint64) {
	if f.path != "" {
		h.markWritten(f.path, f.id, seq)
	} else {
		h.closeUnrecorded.Store(true)
	}
	if pidErr != nil {
		h.noteExitedClose(f, pid, seq)
	}
}

// noteExitedClose holds a close-write whose closer exited for
// AttributeExitedClosers. Nothing is read here: until the closer is shown to
// be the build's its file is not the handler's to read (the formal model's
// FAN-5). Past MaxDigests the close cannot be held; it is then counted
// unrecorded and is a close that may have gone unrecorded.
func (h *Handler) noteExitedClose(f eventFile, pid int, seq uint64) {
	c := ExitedClose{Path: f.path, Pid: pid, Dev: f.dev, Ino: f.ino, id: f.id, Seq: seq, unlinked: f.unlinked}
	h.digestMu.Lock()
	defer h.digestMu.Unlock()
	if h.MaxDigests > 0 && len(h.exited) >= h.MaxDigests {
		h.stats.ExitedClosesUnrecorded.Add(1)
		h.closeUnrecorded.Store(true)
		return
	}
	h.exited = append(h.exited, c)
}

// AttributeExitedClosers decides each held close-write whose closer had
// exited. It is the build's when isBuild says so; nil makes every one
// foreign, which is what every one was before. The caller's isBuild answers
// from a record made while the closer was alive (the eBPF tracer's
// fentry/__fput), never from the pid number alone: a number is reused.
//
// A build close of a workspace file that is the last close-write of its path
// makes that path an unresolved product (FinalCloseWriteDigests): its bytes
// are hashed at attestation time like any other product whose event-time
// digest is missing. Nothing here hashes it: a hash taken after the close is
// not bound to it, since a process holding a writable mapping can change the
// file afterwards without another close (Codex, #15845).
//
// Call it once, after Close: no close-write arrives after that. The held
// closes are handed over and not kept.
func (h *Handler) AttributeExitedClosers(isBuild func(ExitedClose) bool) (build, foreign []ExitedClose) {
	h.digestMu.Lock()
	held := h.exited
	h.exited = nil
	h.digestMu.Unlock()

	for _, c := range held {
		// isBuild sees every held close, an unidentified one included, so
		// it can count what it could not decide; Dev 0 is never the build's.
		if isBuild != nil && isBuild(c) && c.Dev != 0 && c.Path != "" {
			build = append(build, c)
		} else {
			foreign = append(foreign, c)
		}
	}

	h.digestMu.Lock()
	defer h.digestMu.Unlock()
	for _, c := range build {
		if !h.underWorkspace(c.Path) || (h.SkipHash != nil && h.SkipHash(c.Path)) {
			continue
		}
		// A file unlinked before the close is no product: the live path
		// skips it at the same check (handleEvent, #16383), and the name
		// held here is its "(deleted)" link, which no file has.
		if c.unlinked {
			continue
		}
		if last, w := h.written[c.Path]; !w || last != c.Seq {
			continue // a later close of the path decides its bytes
		}
		if h.exitedBuildPaths == nil {
			h.exitedBuildPaths = make(map[string]bool)
		}
		h.exitedBuildPaths[c.Path] = true
	}
	return build, foreign
}
