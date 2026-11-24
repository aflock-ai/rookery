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
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sort"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

const maxStatusRequest = 4 << 10

// Launches is the registry now: every launch whose receipt the platform
// holds and whose invocation has not been seen to end, by user.
func (s *Server) Launches() []nodeevidence.StatusLaunch {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]nodeevidence.StatusLaunch, 0, len(s.live))
	for _, e := range s.live {
		unit, _ := unitName(e.User)
		out = append(out, nodeevidence.StatusLaunch{LaunchID: e.ID, User: e.User, Unit: unit, InvocationID: e.InvocationID,
			MainPID: e.MainPID, ReceiptGitoid: e.receipt.gitoid, StartedAt: e.StartedAt.UTC()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].User < out[j].User })
	return out
}

// ServeStatus answers node.status on ln until ctx ends. It is the 0666
// socket, so it reads one bounded request, answers exactly that one type
// with what the node is running and the URLs and key it uses, and closes
// anything else unanswered. No request changes state.
func (s *Server) ServeStatus(ctx context.Context, ln net.Listener) error {
	return acceptLoop(ctx, ln, maxStatusConns, s.answerStatus)
}

func (s *Server) answerStatus(c net.Conn) {
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if !isStatusRequest(c) {
		return
	}
	st := s.Status
	st.Type, st.Launches = nodeevidence.MsgNodeStatusRes, s.Launches()
	if s.ProcView != nil {
		st.ProcView = s.ProcView()
	}
	_ = json.NewEncoder(c).Encode(st)
}

// isStatusRequest reads one line, at most maxStatusRequest bytes, that is
// exactly {"type":"node.status"}: no other member, no trailing data.
func isStatusRequest(r io.Reader) bool {
	line, err := bufio.NewReader(io.LimitReader(r, maxStatusRequest+1)).ReadBytes('\n')
	if err != nil || len(line) > maxStatusRequest {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	var req struct {
		Type string `json:"type"`
	}
	if dec.Decode(&req) != nil || req.Type != nodeevidence.MsgNodeStatus {
		return false
	}
	return errors.Is(dec.Decode(&struct{}{}), io.EOF)
}
