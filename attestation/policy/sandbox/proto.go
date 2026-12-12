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

//go:build linux || darwin

package sandbox

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Wire format, both directions:
//
//	magic "RSB1" | uint32 big-endian payload length | payload
//
// The request travels parent to child on the child's stdin. The verdict
// travels child to parent on fd 3, a pipe the parent created and owns. The
// verdict frame ends with sha256(nonce || payload), where the nonce is the
// 16 random bytes the parent put in the request. The parent accepts exactly
// one complete frame, then EOF. Anything else is a refusal.
//
// The hash is not a secret-keyed MAC: the child is the same binary and the
// pipe is private, so it defends against truncation, corruption and a stray
// writer holding the fd, not against a child that is already malicious.
// Containment of a malicious child is the cap plus process-group kill.
const (
	magic        = "RSB1"
	maxRequest   = 8 << 20
	maxVerdict   = 16 << 20
	nonceLen     = 16
	headerLen    = 8
	verdictFD    = 3
	digestLen    = sha256.Size
	statusOK     = "ok"
	statusErr    = "error"
	statusRefuse = "refused"
)

type requestFrame struct {
	Nonce   []byte  `json:"nonce"`
	Request Request `json:"request"`
}

type verdictFrame struct {
	Status string  `json:"status"`
	Result *Result `json:"result,omitempty"`
	Code   string  `json:"code,omitempty"`
	Msg    string  `json:"msg,omitempty"`
}

func writeFrame(w io.Writer, payload []byte, trailer []byte) error {
	var h [headerLen]byte
	copy(h[:4], magic)
	binary.BigEndian.PutUint32(h[4:], uint32(len(payload))) //nolint:gosec // callers cap payloads at maxRequest/maxVerdict
	buf := make([]byte, 0, headerLen+len(payload)+len(trailer))
	buf = append(append(append(buf, h[:]...), payload...), trailer...)
	_, err := w.Write(buf)
	return err
}

func sum(nonce, payload []byte) []byte {
	h := sha256.New()
	h.Write(nonce)
	h.Write(payload)
	return h.Sum(nil)
}

// readFrame reads one frame. withDigest says the frame carries a trailing
// digest (verdicts do). It returns payload and digest.
func readFrame(r io.Reader, limit uint32, withDigest bool) (payload, digest []byte, err error) {
	var h [headerLen]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return nil, nil, fmt.Errorf("frame header: %w", err)
	}
	if !bytes.Equal(h[:4], []byte(magic)) {
		return nil, nil, errors.New("frame header: bad magic")
	}
	n := binary.BigEndian.Uint32(h[4:])
	if n > limit {
		return nil, nil, fmt.Errorf("frame length %d over limit %d", n, limit)
	}
	payload = make([]byte, n)
	if _, err = io.ReadFull(r, payload); err != nil {
		return nil, nil, fmt.Errorf("frame body: %w", err)
	}
	if withDigest {
		digest = make([]byte, digestLen)
		if _, err = io.ReadFull(r, digest); err != nil {
			return nil, nil, fmt.Errorf("frame digest: %w", err)
		}
	}
	return payload, digest, nil
}

// readVerdict reads exactly one authenticated verdict and then requires EOF.
func readVerdict(r io.Reader, nonce []byte) (*verdictFrame, error) {
	payload, digest, err := readFrame(r, maxVerdict, true)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(digest, sum(nonce, payload)) != 1 {
		return nil, errors.New("verdict digest mismatch")
	}
	var one [1]byte
	if n, _ := r.Read(one[:]); n != 0 {
		return nil, errors.New("bytes after the verdict (double verdict or trailing garbage)")
	}
	var v verdictFrame
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("verdict not well-formed: %w", err)
	}
	if dec.More() {
		return nil, errors.New("verdict has trailing JSON")
	}
	switch v.Status {
	case statusOK:
		if v.Result == nil {
			return nil, errors.New("ok verdict without a result")
		}
	case statusErr, statusRefuse:
		if v.Result != nil {
			return nil, errors.New("error verdict carries a result")
		}
	default:
		return nil, fmt.Errorf("unknown verdict status %q", v.Status)
	}
	return &v, nil
}

func refuse(code string, cause error, format string, a ...any) *Refusal {
	return &Refusal{Code: code, Detail: fmt.Sprintf(format, a...), cause: cause}
}
