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
	"context"
	"io"
	"strings"
	"testing"
)

// servePeer is serve with an authenticated peer key.
func servePeer(t *testing.T, n *Node, s *script, peer string) ([]frame, error) {
	t.Helper()
	var out bytes.Buffer
	err := n.ServePeer(context.Background(), struct {
		io.Reader
		io.Writer
	}{&s.buf, &out}, peer)
	var frames []frame
	for {
		h, herr := ReadHeader(&out, StandardLimits)
		if herr != nil {
			break
		}
		p, perr := ReadPayload(&out, h)
		if perr != nil {
			t.Fatal(perr)
		}
		frames = append(frames, frame{h.Type, p})
	}
	return frames, err
}

func TestGrantMustNameThePeerKey(t *testing.T) {
	sha := strings.Repeat("a", 40)
	peer := strings.Repeat("c", 64)
	for name, c := range map[string]struct {
		agent, peer string
		ok          bool
		want        string
	}{
		"the peer's own key":       {peer, peer, true, ""},
		"another agent's key":      {strings.Repeat("d", 64), peer, false, "agent key"},
		"no agent key on the link": {"", peer, false, "agent key"},
		"a key but no peer":        {peer, "", false, "agent key"},
		"malformed digest":         {"XYZ", "XYZ", false, "malformed"},
		"uppercase digest":         {strings.Repeat("C", 64), strings.Repeat("C", 64), false, "malformed"},
	} {
		g := grantFor("g1", sha, "test")
		g.AgentKeyDigest = c.agent
		n := newNode(t, initRepo(t))
		n.Verifier = fakeVerifier{"tok": g}
		frames, err := servePeer(t, n, (&script{}).send(TypeOffer, "tok"), c.peer)
		if c.ok {
			if err != nil {
				t.Errorf("%s: refused: %v", name, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		refusal(t, frames, CodeGrant, c.want)
	}
}
