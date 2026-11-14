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

package fanotify

import (
	"fmt"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// Close-write records (rule 2, #18055;
// docs/design/planned/ebpf-ordered-build-written-read.md). Every close-write
// by the build is hashed wherever the file is, not only under the workspace,
// and kept with the file generation it hashed and the CLOCK_MONOTONIC window
// the hash ran in: the eBPF tracer's clock, so a verifier can order the
// digest against every write to that generation. Products are unchanged:
// closeWriteDigests still takes only workspace files.

// EnvVarCloseWriteCap sets the per-file size cap, in bytes, on close-write
// hashing outside the workspace (DefaultCloseWriteCap when unset or not a
// positive integer).
const EnvVarCloseWriteCap = "CILOCK_CLOSE_WRITE_CAP"

// DefaultCloseWriteCap is the per-file size cap on close-write hashing.
const DefaultCloseWriteCap = 16 << 20

// CloseWrite is one close-write the handler hashed or declined. Digest is
// set when HasDigest; otherwise Reason says why there is none.
type CloseWrite struct {
	Path           string
	Dev, Ino       uint64
	Gen            uint32
	StartNs, EndNs uint64
	Digest         [32]byte
	HasDigest      bool
	Reason         string
}

// closeWriteCap reads EnvVarCloseWriteCap.
func closeWriteCap() int64 {
	if n, err := strconv.ParseInt(os.Getenv(EnvVarCloseWriteCap), 10, 64); err == nil && n > 0 {
		return n
	}
	return DefaultCloseWriteCap
}

// capBytes is the handler's per-file cap on close-write hashing outside the
// workspace: closeCap when set, else EnvVarCloseWriteCap or the default.
func (h *Handler) capBytes() int64 {
	if h.closeCap > 0 {
		return h.closeCap
	}
	return closeWriteCap()
}

// monotonicNs is CLOCK_MONOTONIC, the clock bpf_ktime_get_ns reads; 0 if it
// cannot be read.
func monotonicNs() uint64 {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts) != nil {
		return 0
	}
	return uint64(ts.Nano()) //nolint:gosec // G115: CLOCK_MONOTONIC is non-negative
}

// noteCloseWrite keeps one record, up to MaxDigests of them; past the cap the
// close keeps no record, and a verifier finds no digest for it.
func (h *Handler) noteCloseWrite(c CloseWrite) {
	h.digestMu.Lock()
	defer h.digestMu.Unlock()
	if h.MaxDigests > 0 && len(h.closeWrites) >= h.MaxDigests {
		h.stats.DigestsCapHit.Add(1)
		return
	}
	h.closeWrites = append(h.closeWrites, c)
}

// overCap is the reason a file of size bytes is not hashed at close-write.
func overCap(size int64) string { return fmt.Sprintf("close-write over cap (%d bytes)", size) }

// CloseWrites returns every close-write record, in the order kept.
func (h *Handler) CloseWrites() []CloseWrite {
	h.digestMu.Lock()
	defer h.digestMu.Unlock()
	return append([]CloseWrite(nil), h.closeWrites...)
}
