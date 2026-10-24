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

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

// formal:differential cilockd-admission TestWindowsAcceptMatchesTheModel

// leanVectorsPath finds the model's vectors by walking up from the package
// directory. Outside the judge tree (the rookery mirror, or a compiled test
// binary on a Windows runner with no checkout) there are none and the test
// skips; inside it, missing vectors fail.
func leanVectorsPath(t *testing.T) string {
	t.Helper()
	dir, _ := os.Getwd()
	inJudge := false
	for d := dir; ; d = filepath.Dir(d) {
		p := filepath.Join(d, "formal", "cilockd-admission", "vectors", "accept.json")
		if _, err := os.Stat(p); err == nil {
			return p
		}
		if _, err := os.Stat(filepath.Join(d, "subtrees", "rookery", "cilock")); err == nil {
			inJudge = true
		}
		if filepath.Dir(d) == d {
			break
		}
	}
	if inJudge {
		t.Fatal("formal/cilockd-admission/vectors/accept.json is missing from the judge tree")
	}
	t.Skip("accept vectors are not in this checkout")
	return ""
}

// readAcceptCases reads the model vectors into P06 acceptCase.
func readAcceptCases(t *testing.T) []acceptCase {
	t.Helper()
	raw, err := os.ReadFile(leanVectorsPath(t)) //nolint:gosec // a repository path
	if err != nil {
		t.Fatal(err)
	}
	var v struct{ Cases []acceptCase }
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) != 432 {
		t.Fatalf("%d cases, the model enumerates 432", len(v.Cases))
	}
	return v.Cases
}

// TestWindowsAcceptMatchesTheModel runs all 432 model cases through the
// Windows side: each case's remote and lookup become a Windows observation
// fixture that resolveWindowsPeer decides, its peer class becomes a SID that
// classifySID decides, and what those produce goes through decideAccept,
// which is the daemon's own admitConn and routeVerdict (P06). The verdict
// must be the model's.
func TestWindowsAcceptMatchesTheModel(t *testing.T) {
	lookups := map[string]func(*winLookupInput){
		"unique":          func(*winLookupInput) {},
		"zeroRows":        func(in *winLookupInput) { in.before = in.before[:1] },
		"manyRows":        func(in *winLookupInput) { in.before = append(in.before, in.before[1]) },
		"sourcesDisagree": func(in *winLookupInput) { in.proc.Created = in.before[1].created + 1 },
		"notEstablished":  func(in *winLookupInput) { in.before[1].state = 11 },
		"readError":       func(in *winLookupInput) { in.proc.OpenErr = errors.New("denied") },
	}
	cls := sidClasses{daemon: []string{tDaemonSID}, runner: []string{"S-1-5-21-1-2-3-2001"}, registered: []string{"S-1-5-21-1-2-3-3001"}}
	sids := map[string]string{
		"registered": "S-1-5-21-1-2-3-3001", "unregistered": tUserSID, "daemon": tDaemonSID,
		"root": "S-1-5-18", "overflow": "S-1-0-0", "runner": "S-1-5-21-1-2-3-2001",
	}
	for _, c := range readAcceptCases(t) {
		in := okInput()
		in.before = append([]winTCPRow(nil), in.before...)
		lookups[c.Lookup](&in)
		if c.Remote == "other" {
			in.remote = netip.MustParseAddrPort("192.0.2.7:50123")
		}
		in.proc.SID = sids[c.Peer]
		got := acceptCase{Name: c.Name, SelfTest: c.SelfTest, Route: c.Route}
		caller, err := resolveWindowsPeer(in)
		got.Remote, got.Lookup = winLookupOutcome(err)
		got.Peer = classifySID(in.proc.SID, cls)
		if got.Remote == leanOther {
			// Not loopback closes before any lookup; the model still names one.
			got.Lookup = c.Lookup
		}
		if got.Remote != c.Remote || got.Peer != c.Peer || got.Lookup != c.Lookup {
			t.Errorf("%s: windows fixture decided %+v, the case is %+v", c.Name, got, c)
			continue
		}
		if err == nil && caller.UID != in.proc.SID {
			t.Errorf("%s: served UID %q for SID %q", c.Name, caller.UID, in.proc.SID)
		}
		if vd := decideAccept(t, got); vd != c.Verdict {
			t.Errorf("%s: verdict %q, model %q", c.Name, vd, c.Verdict)
		}
	}
}
