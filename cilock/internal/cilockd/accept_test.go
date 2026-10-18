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

// jade:ring local

package cilockd

// formal:differential cilockd-admission TestAcceptMatchesTheModel

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
)

// The model's uid classes, realised as uids under a fixed policy.
var (
	modelPolicy = uidPolicy{daemon: "7", runner: map[string]bool{"8": true}}
	modelUID    = map[string]string{"root": "0", "daemon": "7", "runner": "8", "registered": "1000", "unregistered": "1001"}
	// The lookup outcomes of the model, as the PeerError reasons resolvePeer
	// and the Linux lookup return for them.
	modelLookup = map[string]string{
		"zeroRows":        reasonLookupError,
		"manyRows":        reasonPeerAmbiguous,
		"notEstablished":  reasonPeerNotEstablished,
		"sourcesDisagree": reasonSourcesDisagree,
		"readError":       reasonLookupError,
	}
	modelRoute = map[string]route{"status": routeStatus, "structural": routeStructural, "attestRun": routeOther}
)

type acceptCase struct {
	Name, Remote, Lookup, SelfTest, Peer, Route, Verdict string
}

// decideAccept runs one model case through admitConn and routeVerdict, the
// two functions the daemon runs at accept and per request.
func decideAccept(t *testing.T, c acceptCase) string {
	t.Helper()
	rt, ok := modelRoute[c.Route]
	if !ok {
		t.Fatalf("%s: route %q is not one the code knows", c.Name, c.Route)
	}
	lookup := func() (mcptools.Caller, error) {
		if c.Lookup != "unique" {
			reason, ok := modelLookup[c.Lookup]
			if !ok {
				t.Fatalf("%s: lookup %q is not one the code knows", c.Name, c.Lookup)
			}
			return mcptools.Caller{}, peerErr(reason, "model")
		}
		if c.Peer == "overflow" {
			return mcptools.Caller{}, peerErr(reasonOverflowUID, "model")
		}
		uid, ok := modelUID[c.Peer]
		if !ok {
			t.Fatalf("%s: peer %q is not one the code knows", c.Name, c.Peer)
		}
		return testCallerUID(uid), nil
	}
	caller, reason := admitConn(c.Remote == "loopback", c.SelfTest == "passed", lookup, modelPolicy)
	if reason != "" {
		return "closed-at-accept"
	}
	if ref := routeVerdict(c.SelfTest == "passed", caller, c.Peer == "registered", rt); ref != nil {
		return ref.Code
	}
	return "served"
}

func testCallerUID(uid string) mcptools.Caller {
	c := testCaller
	c.UID = uid
	return c
}

// TestAcceptMatchesTheModel replays every case of the accept model
// (formal/cilockd-admission, ACC-1 to ACC-5, 432 cases) through the code.
func TestAcceptMatchesTheModel(t *testing.T) {
	path := filepath.Join("..", "..", "..", "..", "..", "formal", "cilockd-admission", "vectors", "accept.json")
	raw, err := os.ReadFile(path) //nolint:gosec // the committed model vectors
	if err != nil {
		if os.Getenv("JADE_FORMAL_DIFFERENTIAL") == "1" {
			t.Fatalf("formal:differential: vectors not on disk (%v)", err)
		}
		t.Skipf("formal:differential: vectors not on disk (%v)", err)
	}
	var v struct{ Cases []acceptCase }
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) != 432 {
		t.Fatalf("the model has %d cases, want 432 (formal-basis.md §1)", len(v.Cases))
	}
	for _, c := range v.Cases {
		if got := decideAccept(t, c); got != c.Verdict {
			t.Errorf("%s: code says %s, model says %s", c.Name, got, c.Verdict)
		}
	}
}

// testCaller is a well-formed caller the fixtures use in place of the kernel
// lookup, which the Linux tests drive for real.
var testCaller = Caller{OS: "linux", UID: "1000", Username: "agent", VerifiedBy: mcptools.VerifiedBySockDiag, Cookie: "42"}
