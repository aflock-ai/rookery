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

package nodelaunch

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
)

// SocketPath is where the node listens for launch requests (plan §7.3 item 3).
const SocketPath = nodeevidence.NodeSocketPath

const (
	maxRequestBytes = 256 << 10
	maxArgs         = 256
	maxArgBytes     = 16 << 10
)

// Request is launch.request, the wire type lane A owns. No tenant: the node acts for this host
// only. An empty Workspace means the one the agent's drop-in names.
type Request = nodeevidence.LaunchRequest

// Result is launch.result, the wire type lane A owns: exactly one of an
// uploaded receipt and a Refusal.
type Result = nodeevidence.LaunchResult

// Refusal codes: which stage refused. Message is the error text.
const (
	CodeBusy      = "busy"      // a launch for this agent is already in progress
	CodeRequest   = "request"   // the request did not parse or validate
	CodeUnit      = "unit"      // the unit, its files or the agent account were refused before start
	CodeStart     = "start"     // systemd did not start the unit or report its main pid
	CodeHandshake = "handshake" // the shim exchange failed
	CodeReceipt   = "receipt"   // the read-back, receipt, signature or upload failed
	// CodeNodeIdentity: the node holds no node SPIFFE leaf, so it launches
	// nothing (alps2-node-spiffe.md 3.3). Refused before the unit starts; it is
	// distinct from the node-signer-* codes, which are the agent's sign.sock.
	CodeNodeIdentity = "node-identity"
	// CodeAgentImage: after go, a Mac agent pid did not run the image its
	// receipt names (ImageViolation); the box is killed.
	CodeAgentImage = "agent_image"
	// CodeNodeBusy: node.sock is at its cap of launches being started;
	// nothing was judged and the same request may be retried later.
	CodeNodeBusy = nodeevidence.RefuseNodeBusy
)

func refusal(code string, err error) Result {
	return Result{Type: nodeevidence.MsgLaunchResult, Refusal: &nodeevidence.Refusal{Code: code, Message: err.Error()}}
}

// ReadRequest decodes exactly one request line (at most maxRequestBytes, no unknown fields, no
// trailing data) whose argv[0] is a clean absolute path and whose arguments hold no NUL.
func ReadRequest(r io.Reader) (Request, error) {
	raw, err := bufio.NewReader(io.LimitReader(r, maxRequestBytes+1)).ReadBytes('\n')
	if len(raw) > maxRequestBytes {
		return Request{}, fmt.Errorf("launch request exceeds %d bytes", maxRequestBytes)
	}
	if err != nil {
		return Request{}, fmt.Errorf("launch request: want one line: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var req Request
	if err := dec.Decode(&req); err != nil {
		return Request{}, fmt.Errorf("launch request: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) { // More() is false before a stray } or ]
		return Request{}, errors.New("launch request: trailing data")
	}
	return req, validateRequest(req)
}

func validateRequest(r Request) error {
	if r.Type != nodeevidence.MsgLaunchRequest {
		return fmt.Errorf("launch request type %q", r.Type)
	}
	if _, err := nodeunit.UnitName(r.User); err != nil {
		return err
	}
	if r.Workspace != "" {
		if _, err := nodeunit.RenderDropIn(nodeunit.AgentSpec{User: r.User, Workspace: r.Workspace}); err != nil {
			return err
		}
	}
	if len(r.Argv) == 0 || len(r.Argv) > maxArgs {
		return fmt.Errorf("argv: want 1 to %d arguments", maxArgs)
	}
	if !path.IsAbs(r.Argv[0]) || path.Clean(r.Argv[0]) != r.Argv[0] {
		return fmt.Errorf("argv[0] %q: want a clean absolute path", r.Argv[0])
	}
	for i, a := range r.Argv {
		if len(a) > maxArgBytes || bytes.IndexByte([]byte(a), 0) >= 0 {
			return fmt.Errorf("argv[%d]: over %d bytes or holds a NUL", i, maxArgBytes)
		}
	}
	return nil
}

func writeResult(w io.Writer, res Result) error {
	res.Type = nodeevidence.MsgLaunchResult
	return json.NewEncoder(w).Encode(res)
}
