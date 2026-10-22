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
func (s *Server) Serve(ctx context.Context, rw io.ReadWriter) error {
	var req nodeevidence.SignRequest
	if err := nodeevidence.ReadSignLine(rw, nodeevidence.SignRequestLineCap(s.MaxStatementBytes), &req); err != nil {
		code := nodeevidence.RefuseSignerRequest
		if errors.Is(err, nodeevidence.ErrSignLineTooLong) {
			code = nodeevidence.RefuseSignerOversize
		}
		return write(rw, refused(code, "the request is not one well-formed sign line"))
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
	s.once.Do(func() { s.slot = make(chan struct{}, 1) })
	wait := s.Wait
	if wait == 0 {
		wait = QuotaWait
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case s.slot <- struct{}{}:
	case <-timer.C:
		return nil, &nodeevidence.Refusal{Code: nodeevidence.RefuseSignerBusy, Message: "another statement is being signed for this launch"}
	case <-ctx.Done():
		return nil, &nodeevidence.Refusal{Code: nodeevidence.RefuseSignerBusy, Message: "the node stopped while waiting to sign"}
	}
	release := func() { <-s.slot }
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.issued >= Quota {
		release()
		return nil, &nodeevidence.Refusal{Code: nodeevidence.RefuseSignerQuota, Message: "this launch has used its signatures"}
	}
	s.issued++
	return release, nil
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
