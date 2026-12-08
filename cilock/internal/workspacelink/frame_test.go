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
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	for _, c := range []struct {
		t Type
		p string
	}{{TypeOffer, "token"}, {TypeRun, "test"}, {TypeFetch, ""}, {TypeStream, "line\n"}, {TypeAck, "{}"}} {
		if err := WriteFrame(&buf, StandardLimits, c.t, []byte(c.p)); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []string{"token", "test", "", "line\n", "{}"} {
		h, err := ReadHeader(&buf, StandardLimits)
		if err != nil {
			t.Fatal(err)
		}
		p, err := ReadPayload(&buf, h)
		if err != nil || string(p) != want {
			t.Fatalf("payload = %q, %v; want %q", p, err, want)
		}
	}
	if _, err := ReadHeader(&buf, StandardLimits); !errors.Is(err, io.EOF) {
		t.Fatalf("clean end = %v, want io.EOF", err)
	}
}

func hdr(t byte, n uint32) []byte {
	b := []byte{t, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(b[1:], n)
	return b
}

func TestReadHeaderRefusals(t *testing.T) {
	small := Limits{MaxBundle: 10, MaxResults: 10}
	for name, c := range map[string]struct {
		in   []byte
		want string
	}{
		"unknown type zero":  {hdr(0, 0), "unknown frame type 0"},
		"unknown type high":  {hdr(200, 1), "unknown frame type 200"},
		"offer over cap":     {hdr(byte(TypeOffer), maxOfferBytes+1), "exceeds"},
		"run over cap":       {hdr(byte(TypeRun), maxRunBytes+1), "exceeds"},
		"stream over cap":    {hdr(byte(TypeStream), maxStreamBytes+1), "exceeds"},
		"bundle over limit":  {hdr(byte(TypePushObjects), 11), "exceeds the 10 byte cap"},
		"bundle length max":  {hdr(byte(TypePushObjects), 0xffffffff), "exceeds"},
		"results over limit": {hdr(byte(TypeFetch), 11), "exceeds"},
		"truncated header":   {[]byte{1, 0, 0}, "reading header"},
	} {
		_, err := ReadHeader(bytes.NewReader(c.in), small)
		if err == nil || !errors.Is(err, ErrFrame) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want ErrFrame containing %q", name, err, c.want)
		}
	}
}

func TestReadPayloadRefusals(t *testing.T) {
	if _, err := ReadPayload(bytes.NewReader([]byte("ab")), Header{TypeOffer, 5}); err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Errorf("short payload err = %v", err)
	}
	if _, err := ReadPayload(bytes.NewReader(nil), Header{TypePushObjects, 0}); err == nil || !strings.Contains(err.Error(), "streamed") {
		t.Errorf("push-objects must not be buffered, err = %v", err)
	}
}

func TestWriteFrameRefusals(t *testing.T) {
	if err := WriteFrame(io.Discard, StandardLimits, Type(99), nil); err == nil {
		t.Error("wrote an unknown type")
	}
	if err := WriteFrame(io.Discard, StandardLimits, TypeRun, make([]byte, maxRunBytes+1)); err == nil {
		t.Error("wrote an oversize frame")
	}
}

// FuzzReadFrames drives the parser the way the node does: header, then payload
// (buffered, or drained for a bundle), until the input ends or a frame is
// refused. It must never panic and never return a payload longer than the cap.
func FuzzReadFrames(f *testing.F) {
	f.Add([]byte{})
	f.Add(append(hdr(byte(TypeOffer), 3), "abc"...))
	f.Add(append(hdr(byte(TypeRun), 4), "test"...))
	f.Add(hdr(byte(TypePushObjects), 2))
	f.Add(hdr(byte(TypeFetch), 0xffffffff))
	f.Add(hdr(99, 0))
	lim := Limits{MaxBundle: 1 << 12, MaxResults: 1 << 12}
	f.Fuzz(func(t *testing.T, data []byte) {
		r := bytes.NewReader(data)
		for i := 0; i < 64; i++ {
			h, err := ReadHeader(r, lim)
			if err != nil {
				return
			}
			max, ok := lim.cap(h.Type)
			if !ok || h.Len > max {
				t.Fatalf("ReadHeader admitted %v", h)
			}
			if h.Type == TypePushObjects {
				if _, err := io.CopyN(io.Discard, r, int64(h.Len)); err != nil {
					return
				}
				continue
			}
			p, err := ReadPayload(r, h)
			if err != nil {
				return
			}
			if uint32(len(p)) != h.Len {
				t.Fatalf("payload %d bytes for header %v", len(p), h)
			}
		}
	})
}
