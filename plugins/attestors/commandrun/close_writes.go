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

import "encoding/hex"

// closeWriteRecord is one close-write the fanotify handler hashed or
// declined, with the file generation and the CLOCK_MONOTONIC window of the
// hash (fanotify/close_records_linux.go; rule 2, #18055). Absolute times.
type closeWriteRecord struct {
	path           string
	dev, ino       uint64
	gen            uint32
	startNs, endNs uint64
	digest         [32]byte
	hasDigest      bool
	reason         string
}

// V02CloseWrite is a closeWriteRecord on the wire: times are nanoseconds since
// the trace's origin, and either SHA256 or Reason is set.
type V02CloseWrite struct {
	PathID  int    `json:"pathId"`
	Dev     uint64 `json:"dev"`
	Ino     uint64 `json:"ino"`
	Gen     uint32 `json:"gen,omitempty"`
	StartNs uint64 `json:"startNs,omitempty"`
	EndNs   uint64 `json:"endNs,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

func (in *v02Interner) closeWrites(recs []closeWriteRecord) []V02CloseWrite {
	if len(recs) == 0 {
		return nil
	}
	out := make([]V02CloseWrite, 0, len(recs))
	for _, r := range recs {
		c := V02CloseWrite{PathID: in.path(r.path), Dev: r.dev, Ino: r.ino, Gen: r.gen, Reason: r.reason}
		if r.hasDigest {
			c.SHA256 = hex.EncodeToString(r.digest[:])
			c.StartNs, c.EndNs = openSinceOrigin(r.startNs, in.origin), openSinceOrigin(r.endNs, in.origin)
		}
		out = append(out, c)
	}
	return out
}

func (d v02Deinterner) closeWrites(cs []V02CloseWrite) []closeWriteRecord {
	if len(cs) == 0 {
		return nil
	}
	out := make([]closeWriteRecord, 0, len(cs))
	for _, c := range cs {
		r := closeWriteRecord{path: d.path(c.PathID), dev: c.Dev, ino: c.Ino, gen: c.Gen, startNs: c.StartNs, endNs: c.EndNs, reason: c.Reason}
		if b, err := hex.DecodeString(c.SHA256); err == nil && len(b) == 32 {
			r.hasDigest = copy(r.digest[:], b) == 32
		}
		out = append(out, r)
	}
	return out
}
