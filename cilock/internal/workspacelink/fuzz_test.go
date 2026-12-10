// jade:ring local

// Copyright 2026 TestifySec, Inc.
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

package workspacelink

import (
	"bytes"
	"testing"
)

// FuzzFrames feeds the frame parser arbitrary bytes, as a peer can: it must
// not panic, must never admit a type outside the vocabulary or a length over
// the type's cap, must never return more payload than the header named, and
// whatever it accepts must write back to the same bytes.
func FuzzFrames(f *testing.F) {
	lim := Limits{MaxBundle: 1 << 20, MaxResults: 1 << 16}
	for _, seed := range [][]byte{
		{}, hdr(byte(TypeCancel), 0), hdr(byte(TypeCancel), 1), hdr(byte(TypeOffer), 3), hdr(9, 0), hdr(0, 0),
		append(hdr(byte(TypeRun), 4), "test"...), append(hdr(byte(TypeAck), 2), "{}"...), hdr(byte(TypeStream), 1<<31),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		r := bytes.NewReader(b)
		for {
			h, err := ReadHeader(r, lim)
			if err != nil {
				return
			}
			max, ok := lim.cap(h.Type)
			if !ok || h.Len > max {
				t.Fatalf("admitted %s with %d bytes (cap %d, known %v)", h.Type, h.Len, max, ok)
			}
			if h.Type == TypePushObjects {
				if _, err := ReadPayload(r, h); err == nil {
					t.Fatal("a bundle was buffered")
				}
				return
			}
			p, err := ReadPayload(r, h)
			if err != nil {
				return
			}
			if uint32(len(p)) != h.Len { //nolint:gosec // len fits: it is at most the cap
				t.Fatalf("payload of %d bytes for a header of %d", len(p), h.Len)
			}
			var out bytes.Buffer
			if err := WriteFrame(&out, lim, h.Type, p); err != nil {
				t.Fatalf("an accepted frame does not write back: %v", err)
			}
			if !bytes.Equal(out.Bytes()[:headerLen], hdr(byte(h.Type), h.Len)) {
				t.Fatal("an accepted frame writes back to another header")
			}
		}
	})
}
