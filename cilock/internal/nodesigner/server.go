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

// Package nodesigner is the ALPS 2 node's signer door
// (docs/design/planned/alps2-node-signer.md): one server per launch, behind
// sign.sock in the directory the unit bind-mounts. It checks a collection
// statement's shape and binding, enforces the launch's quota, and hands the
// exact bytes to a Backend that signs, timestamps and uploads them.
//
// It never holds the node's TPM key: the receipt key and the collection key
// are different keys, and import_test.go keeps it that way. Who is asking is
// the listener's question (the kernel's answer per connection), answered
// before Serve reads a byte.
package nodesigner

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

const (
	// Quota is how many statements one launch may have signed (section 4.2
	// step 9). Every request that reaches the backend counts, signed or not.
	Quota = 256
	// QuotaWait is how long a request waits for the one in flight.
	QuotaWait = 2 * time.Minute
)

// Launch is the one launch a Server signs for. The listener's registry entry
// supplies it; no request member can change it.
type Launch struct {
	ID            string
	ReceiptGitoid string // lowercase hex of the uploaded receipt's gitoid
	Principal     string // the SPIFFE ID leaves are requested for
	// SessionKey is the per-launch key the receipt commits to, held only in
	// the node's memory; the backend requests leaves for it.
	SessionKey *ecdsa.PrivateKey
}

// Backend signs, timestamps and uploads payload under l's principal and
// returns the uploaded envelope's exact bytes and gitoid. A failure is a
// refusal carrying a node-signer code (identity, timestamp or upload); a
// backend never returns an envelope it did not upload.
type Backend interface {
	Sign(ctx context.Context, l Launch, payloadType string, payload []byte) (envelope []byte, gitoid string, refusal *nodeevidence.Refusal)
}

// Server answers sign.info and sign.request for one launch.
type Server struct {
	Launch            Launch
	Backend           Backend
	MaxStatementBytes int
	// Wait overrides QuotaWait; zero means QuotaWait.
	Wait time.Duration

	once   sync.Once
	slot   chan struct{}
	large  chan struct{} // one request line over the collection cap in memory at a time
	mu     sync.Mutex
	issued int
	signed []string // gitoids of the envelopes uploaded for this launch, in order
}

// Signed is every gitoid this server returned a signed, uploaded envelope
// for: never nil, so a launch that signed nothing reports [].
func (s *Server) Signed() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.signed...)
}

// Serve reads one request line from rw and writes one answer line. The
// caller has already established the peer is this launch, and closes rw.
//
// The line is read in two tiers. Up to the collection cap's line, any number
// of connections at once. Past it only a companion can still fit (its kind's
// ceiling is larger, see statementCeiling), so the rest is read only after
// taking the launch's one large slot: the node holds at most one such line
// per launch in memory, never one per connection. A line over every ceiling
// is read to its end and discarded, never buffered, and answered as
// node-signer-oversize: closing on an unread line would break the agent's
// write and read as an unreachable signer.
func (s *Server) Serve(ctx context.Context, rw io.ReadWriter) error {
	s.init()
	br := bufio.NewReaderSize(rw, 64<<10)
	raw, release, r, err := s.readRequest(ctx, br)
	defer release()
	if r != nil {
		return write(rw, nodeevidence.SignResult{Type: nodeevidence.MsgSignResult, Refusal: r})
	}
	var req nodeevidence.SignRequest
	if err == nil {
		err = nodeevidence.DecodeSignLine(raw, &req)
	}
	if err != nil {
		return write(rw, refused(nodeevidence.RefuseSignerRequest, "the request is not one well-formed sign line"))
	}
	if err := req.Check(); err != nil {
		return write(rw, refused(nodeevidence.RefuseSignerRequest, "the request's members do not fit its type"))
	}
	if req.Type == nodeevidence.MsgSignInfo {
		return write(rw, nodeevidence.SignInfo{
			Type: nodeevidence.MsgSignInfoResult, LaunchID: s.Launch.ID, ReceiptGitoid: s.Launch.ReceiptGitoid,
			Principal: s.Launch.Principal, MaxStatementBytes: s.MaxStatementBytes,
			PayloadType: intoto.PayloadType, PredicateTypes: PredicateTypes,
		})
	}
	return write(rw, s.sign(ctx, req))
}

func (s *Server) sign(ctx context.Context, req nodeevidence.SignRequest) nodeevidence.SignResult {
	if req.LaunchID != s.Launch.ID || req.ReceiptGitoid != s.Launch.ReceiptGitoid {
		return refused(nodeevidence.RefuseSignerBinding, "the request names another launch or receipt")
	}
	payload, err := base64.StdEncoding.Strict().DecodeString(req.PayloadB64)
	if err != nil {
		return refused(nodeevidence.RefuseSignerRequest, "payload_b64 is not standard base64")
	}
	// Every check below and the signature use this one slice.
	if r := Validate(req.PayloadType, payload, s.Launch.ReceiptGitoid, s.MaxStatementBytes); r != nil {
		return nodeevidence.SignResult{Type: nodeevidence.MsgSignResult, Refusal: r}
	}
	release, r := s.acquire(ctx)
	if r != nil {
		return nodeevidence.SignResult{Type: nodeevidence.MsgSignResult, Refusal: r}
	}
	defer release()
	env, gitoid, r := s.Backend.Sign(ctx, s.Launch, req.PayloadType, payload)
	switch {
	case r != nil:
		return nodeevidence.SignResult{Type: nodeevidence.MsgSignResult, Refusal: r}
	case len(env) == 0 || gitoid == "":
		return refused(nodeevidence.RefuseSignerUpload, "the signer returned no uploaded envelope")
	}
	s.mu.Lock()
	s.signed = append(s.signed, gitoid)
	s.mu.Unlock()
	return nodeevidence.SignResult{Type: nodeevidence.MsgSignResult,
		EnvelopeB64: base64.StdEncoding.EncodeToString(env), Gitoid: gitoid}
}

// acquire takes the one in-flight slot, waiting up to the quota wait, then
// spends one of the launch's Quota.
func (s *Server) acquire(ctx context.Context) (func(), *nodeevidence.Refusal) {
	s.init()
	release, r := s.take(ctx, s.slot, "another statement is being signed for this launch")
	if r != nil {
		return nil, r
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.issued >= Quota {
		release()
		return nil, &nodeevidence.Refusal{Code: nodeevidence.RefuseSignerQuota, Message: "this launch has used its signatures"}
	}
	s.issued++
	return release, nil
}

func (s *Server) init() {
	s.once.Do(func() { s.slot, s.large = make(chan struct{}, 1), make(chan struct{}, 1) })
}

// admitLarge takes the launch's one slot for a request line over the
// collection cap, waiting as long as a signature would.
func (s *Server) admitLarge(ctx context.Context) (func(), *nodeevidence.Refusal) {
	return s.take(ctx, s.large, "another large statement is being read for this launch")
}

// take waits up to the quota wait for one of slot's places.
func (s *Server) take(ctx context.Context, slot chan struct{}, busy string) (func(), *nodeevidence.Refusal) {
	wait := s.Wait
	if wait == 0 {
		wait = QuotaWait
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case slot <- struct{}{}:
		return func() { <-slot }, nil
	case <-timer.C:
		return nil, &nodeevidence.Refusal{Code: nodeevidence.RefuseSignerBusy, Message: busy}
	case <-ctx.Done():
		return nil, &nodeevidence.Refusal{Code: nodeevidence.RefuseSignerBusy, Message: "the node stopped while waiting to sign"}
	}
}

// readRequest reads one request line in the two tiers Serve describes. It
// returns the line, a release for the large slot (a no-op when none was
// taken), and either a refusal to answer with or a read error. complete is
// whether the newline has been read: only an incomplete line is read further
// or drained, since reading on past a complete one would wait for a newline
// the agent never sends.
func (s *Server) readRequest(ctx context.Context, br *bufio.Reader) ([]byte, func(), *nodeevidence.Refusal, error) {
	noop := func() {}
	collectionCap := nodeevidence.SignRequestLineCap(s.MaxStatementBytes)
	limit := MaxRequestStatementBytes(s.MaxStatementBytes)
	raw, complete, err := readLine(br, nil, collectionCap)
	if err != nil || len(raw) <= collectionCap {
		return raw, noop, nil, err
	}
	release, r := s.admitLarge(ctx)
	if r != nil {
		drainIfOpen(br, complete)
		return nil, noop, r, nil
	}
	if !complete {
		raw, complete, err = readLine(br, raw, nodeevidence.SignRequestLineCap(limit))
	}
	if err != nil || len(raw) <= nodeevidence.SignRequestLineCap(limit) {
		return raw, release, nil, err
	}
	read := int64(len(raw)) + drainIfOpen(br, complete)
	return nil, release, refuse(nodeevidence.RefuseSignerOversize,
		"the request line is at least %d bytes, over the %d byte line cap for a statement of at most %d bytes",
		read, nodeevidence.SignRequestLineCap(limit), limit), nil
}

// drainIfOpen drains the rest of an incomplete line and reports what it read.
func drainIfOpen(br *bufio.Reader, complete bool) int64 {
	if complete {
		return 0
	}
	return drain(br)
}

// readLine appends br's bytes to buf through the first newline, or until buf
// holds more than limit bytes, having read at most one buffer past it.
// complete reports whether the newline was read: a line can end in the very
// chunk that carries it over limit, and then nothing of it is left to read.
func readLine(br *bufio.Reader, buf []byte, limit int) (_ []byte, complete bool, _ error) {
	for {
		chunk, err := br.ReadSlice('\n')
		buf = append(buf, chunk...)
		switch {
		case err == nil:
			return buf, true, nil
		case !errors.Is(err, bufio.ErrBufferFull):
			return buf, false, err
		case len(buf) > limit:
			return buf, false, nil
		}
	}
}

// drainLimit bounds how much of an over-cap line the node reads, and
// discards, to answer it; past it the node answers anyway. The connection's
// read deadline bounds the time.
const drainLimit = 1 << 30

// drain reads and discards br through the next newline, at most drainLimit
// bytes, and returns how many it read. Nothing is kept.
func drain(br *bufio.Reader) int64 {
	var n int64
	for n < drainLimit {
		chunk, err := br.ReadSlice('\n')
		n += int64(len(chunk))
		if !errors.Is(err, bufio.ErrBufferFull) {
			break
		}
	}
	return n
}

func refused(code, msg string) nodeevidence.SignResult {
	return nodeevidence.SignResult{Type: nodeevidence.MsgSignResult, Refusal: &nodeevidence.Refusal{Code: code, Message: msg}}
}

func write(w io.Writer, msg any) error {
	b, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}
