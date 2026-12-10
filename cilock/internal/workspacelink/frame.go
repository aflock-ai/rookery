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

// Package workspacelink is the node end of the agent-to-workspace job
// protocol (docs/design/planned/pushgate-compute.md 4.6). It speaks typed,
// length-prefixed frames over any io.ReadWriter; the transport (QUIC, TLS 1.3,
// post-quantum, hole punching) is a separate layer that hands this package a
// connection. Like the node launcher's local socket
// (internal/nodelaunch/protocol.go) the vocabulary is closed: there is no
// frame that carries a command line, a path or an argv. The agent names a step;
// the node maps it to argv itself.
package workspacelink

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Type is the one-byte frame type.
type Type byte

const (
	// Agent to node.

	TypeOffer       Type = 1 // payload: the grant token (text). Node answers with TypeAck.
	TypePushObjects Type = 2 // payload: git bundle bytes, streamed. Node answers with TypeAck.
	TypeRun         Type = 3 // payload: the step name. Node answers with TypeStream frames, then TypeAck.
	TypeFetch       Type = 4 // payload: empty. Node answers with TypeFetch carrying the results.
	// TypeCancel (payload: empty) asks the node to end the running step. It is
	// legal only between Run and the run's Ack; the node ends the step and
	// answers the Ack with ExitStatus "killed".
	TypeCancel Type = 8

	// Node to agent.

	TypeStream  Type = 5 // payload: log bytes.
	TypeAck     Type = 6 // payload: JSON Ack.
	TypeRefusal Type = 7 // payload: JSON Refusal; the node closes the link after it.
)

func (t Type) String() string {
	switch t {
	case TypeOffer:
		return "offer"
	case TypePushObjects:
		return "push-objects"
	case TypeRun:
		return "run"
	case TypeFetch:
		return "fetch"
	case TypeCancel:
		return "cancel"
	case TypeStream:
		return "stream"
	case TypeAck:
		return "ack"
	case TypeRefusal:
		return "refusal"
	}
	return fmt.Sprintf("unknown(%d)", byte(t))
}

const headerLen = 5

// Fixed per-type payload caps. The two caller-tunable ones live in Limits.
const (
	maxOfferBytes   = 8 << 10
	maxRunBytes     = 64
	maxStreamBytes  = 64 << 10
	maxControlBytes = 4 << 10 // Ack and Refusal
)

// Limits bounds the two payloads whose size depends on the repository.
type Limits struct {
	MaxBundle  uint32 // PushObjects payload
	MaxResults uint32 // Fetch payload, node to agent
}

// StandardLimits are 1 GiB of bundle and 16 MiB of results.
var StandardLimits = Limits{MaxBundle: 1 << 30, MaxResults: 16 << 20}

// Header is a parsed frame header. Len is validated against the type's cap.
type Header struct {
	Type Type
	Len  uint32
}

// ErrFrame wraps every frame-level refusal.
var ErrFrame = errors.New("workspacelink: frame")

func frameErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrFrame, fmt.Sprintf(format, args...))
}

func (l Limits) cap(t Type) (uint32, bool) {
	switch t {
	case TypeOffer:
		return maxOfferBytes, true
	case TypePushObjects:
		return l.MaxBundle, true
	case TypeRun:
		return maxRunBytes, true
	case TypeFetch:
		return l.MaxResults, true
	case TypeCancel:
		return 0, true
	case TypeStream:
		return maxStreamBytes, true
	case TypeAck, TypeRefusal:
		return maxControlBytes, true
	}
	return 0, false
}

// ReadHeader reads one frame header and refuses an unknown type or a length
// over the type's cap, before any payload byte is read. It returns io.EOF
// only for a clean end between frames.
func ReadHeader(r io.Reader, lim Limits) (Header, error) {
	var b [headerLen]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return Header{}, io.EOF
		}
		return Header{}, frameErr("reading header: %v", err)
	}
	h := Header{Type: Type(b[0]), Len: binary.BigEndian.Uint32(b[1:])}
	max, ok := lim.cap(h.Type)
	if !ok {
		return Header{}, frameErr("unknown frame type %d", b[0])
	}
	if h.Len > max {
		return Header{}, frameErr("%s payload of %d bytes exceeds the %d byte cap", h.Type, h.Len, max)
	}
	return h, nil
}

// ReadPayload reads the payload of a header ReadHeader returned. PushObjects
// is refused: it is read with io.CopyN so a bundle is never held in memory.
// The buffer is grown as bytes arrive, so a header that lies about its length
// costs only what the peer actually sends.
func ReadPayload(r io.Reader, h Header) ([]byte, error) {
	if h.Type == TypePushObjects {
		return nil, frameErr("%s is streamed, not buffered", h.Type)
	}
	buf, err := io.ReadAll(io.LimitReader(r, int64(h.Len)))
	if err != nil {
		return nil, frameErr("reading %s payload: %v", h.Type, err)
	}
	if len(buf) != int(h.Len) {
		return nil, frameErr("%s payload truncated: got %d of %d bytes", h.Type, len(buf), h.Len)
	}
	return buf, nil
}

// WriteHeader writes the header of a frame whose n payload bytes the caller
// streams after it (an agent's PushObjects bundle, which is never held in
// memory). n is checked against the type's cap as WriteFrame checks a payload.
func WriteHeader(w io.Writer, lim Limits, t Type, n int64) error {
	max, ok := lim.cap(t)
	if !ok {
		return frameErr("cannot write unknown frame type %d", byte(t))
	}
	if n < 0 || uint64(n) > uint64(max) {
		return frameErr("%s payload of %d bytes exceeds the %d byte cap", t, n, max)
	}
	var b [headerLen]byte
	b[0] = byte(t)
	binary.BigEndian.PutUint32(b[1:], uint32(n)) //nolint:gosec // n is checked against the cap above
	if _, err := w.Write(b[:]); err != nil {
		return frameErr("writing %s header: %v", t, err)
	}
	return nil
}

// WriteFrame writes one frame whose payload is held in memory.
func WriteFrame(w io.Writer, lim Limits, t Type, payload []byte) error {
	max, ok := lim.cap(t)
	if !ok {
		return frameErr("cannot write unknown frame type %d", byte(t))
	}
	if uint64(len(payload)) > uint64(max) {
		return frameErr("%s payload of %d bytes exceeds the %d byte cap", t, len(payload), max)
	}
	b := make([]byte, headerLen, headerLen+len(payload))
	b[0] = byte(t)
	binary.BigEndian.PutUint32(b[1:], uint32(len(payload))) //nolint:gosec // len is checked against the cap above
	if _, err := w.Write(append(b, payload...)); err != nil {
		return frameErr("writing %s: %v", t, err)
	}
	return nil
}
