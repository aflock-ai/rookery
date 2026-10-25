// jade:ring local

// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package esobserver

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

const (
	testLaunch  = "0e9d6b1c-4a0f-4c2e-9a51-6f1d2c3b4a50"
	testReceipt = "gitoid:blob:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

var (
	testCDHash = strings.Repeat("c", 40)
	testID     = Identity{CDHash: testCDHash, Signing: nodeevidence.ObserverSigningDeveloperID}
)

// The measured reports, through Statement, pass or fail B5 exactly as the
// report's own Failures say, so nothing is lost or made cleaner on the way.
func TestStatementAgreesWithTheReport(t *testing.T) {
	for _, name := range []string{"plain.json", "setid-calls.json", "setuid-image.json", "setgid-image.json", "orphan.json", "fork-storm.json"} {
		t.Run(name, func(t *testing.T) {
			rep := fixture(t, name)
			lp := Statement(Observation{Report: rep, Identity: testID}, testLaunch, testReceipt)
			got, want := nodeevidence.PrivilegeFailures(lp), rep.Failures()
			if (len(got) == 0) != (len(want) == 0) {
				t.Fatalf("statement failures %q, report failures %q", got, want)
			}
			if lp.LaunchID != testLaunch || lp.ReceiptGitoid != testReceipt || lp.Observer.CDHash != testCDHash {
				t.Fatalf("statement not bound: %+v", lp)
			}
			if lp.Status == StatusObserved && lp.RootPID != int64(rep.RootPID) {
				t.Fatalf("root_pid %d, the report's %d", lp.RootPID, rep.RootPID)
			}
		})
	}
}

// A failed setuid(0) is counted and passes; a setuid image is a change, and
// its path never reaches the statement.
func TestStatementCountsSetIDCallsAndDropsPaths(t *testing.T) {
	calls := Statement(Observation{Report: fixture(t, "setid-calls.json"), Identity: testID}, testLaunch, testReceipt)
	if calls.Events.SetID == 0 || len(nodeevidence.PrivilegeFailures(calls)) != 0 {
		t.Fatalf("set-id calls with no change: %+v failures %q", calls.Events, nodeevidence.PrivilegeFailures(calls))
	}
	rep := fixture(t, "setuid-image.json")
	if len(rep.Changes) == 0 || rep.Changes[0].Path == "" {
		t.Fatal("the fixture has no path to drop")
	}
	lp := Statement(Observation{Report: rep, Identity: testID}, testLaunch, testReceipt)
	b, err := json.Marshal(lp)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), rep.Changes[0].Path) || strings.Contains(string(b), `"path"`) {
		t.Fatalf("the statement carries an agent-chosen path: %s", b)
	}
	if lp.PrivilegeChanges == 0 || len(nodeevidence.PrivilegeFailures(lp)) == 0 {
		t.Fatalf("a setuid image passed: %+v", lp)
	}
}

// Nothing Statement cannot carry exactly comes out cleaner: each of these
// becomes a statement that fails B5 with zero counts.
func TestStatementNeverCleanerThanTheReport(t *testing.T) {
	cases := map[string]func(*Observation){
		"no cdhash read from the observer":   func(o *Observation) { o.CDHash = "" },
		"a cdhash that is not one":           func(o *Observation) { o.CDHash = "not-hex" },
		"no signing class read":              func(o *Observation) { o.Signing = "" },
		"a signing class no check returns":   func(o *Observation) { o.Signing = "ad-hoc" },
		"sequence numbers not tracked":       func(o *Observation) { o.Report.SeqTracked = false },
		"a negative outlived count":          func(o *Observation) { o.Report.Outlived = -1 },
		"no root pid":                        func(o *Observation) { o.Report.RootPID = 0 },
		"an observer version with odd bytes": func(o *Observation) { o.Report.ObserverVersion = "0.1.0\n" },
		"a change row with no pid": func(o *Observation) {
			o.Report.Changes = []Change{{Kind: "creds"}}
			o.Report.PrivilegeChanges, o.Report.ChangesOmitted = 1, 0
		},
		"more exec rows than the statement holds": func(o *Observation) {
			o.Report.V, o.Report.RootExecs = 2, make([]RootExec, nodeevidence.MaxRootExecs+1)
		},
		"unavailable":     func(o *Observation) { o.Report.Status = StatusUnavailable },
		"failed":          func(o *Observation) { o.Report.Status = StatusFailed },
		"an empty status": func(o *Observation) { o.Report.Status = "" },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			o := Observation{Report: fixture(t, "plain.json"), Identity: testID}
			mut(&o)
			lp := Statement(o, testLaunch, testReceipt)
			if len(nodeevidence.PrivilegeFailures(lp)) == 0 {
				t.Fatalf("passed B5: %+v", lp)
			}
			if lp.Status == StatusObserved || lp.Events != (nodeevidence.PrivilegeEvents{}) || len(lp.Changes) != 0 || lp.Changes == nil || lp.RootPID != 0 ||
				lp.RootExecs == nil || len(lp.RootExecs) != 0 || lp.RootExecsOmitted != 0 {
				t.Fatalf("want a blank statement that is not observed, got %+v", lp)
			}
		})
	}
}

// A v2 report's exec chain of the root reaches the statement row for row,
// in order, with its omitted count: B5 reads its last row (V5-30). A v1
// report has none, and its statement an empty chain, which B5 refuses.
func TestStatementCarriesTheRootsExecChain(t *testing.T) {
	o := Observation{Report: fixture(t, "plain.json"), Identity: testID}
	o.Report.V = 2
	pid := o.Report.RootPID
	o.Report.RootExecs = []RootExec{{PID: pid, PIDVersion: 1, CDHash: strings.Repeat("6", 40), CSFlags: 0x2000001},
		{PID: pid, PIDVersion: 2, CDHash: strings.Repeat("5", 40)}, {PID: pid, PIDVersion: 3, CDHash: strings.Repeat("a", 40), CSFlags: 7}}
	o.Report.RootExecsOmitted = 2
	lp := Statement(o, testLaunch, testReceipt)
	if lp.Status != StatusObserved || lp.Observer.Signing != nodeevidence.ObserverSigningDeveloperID {
		t.Fatalf("want an observed statement from a developer-id observer, got status %q signing %q", lp.Status, lp.Observer.Signing)
	}
	want := []nodeevidence.PrivilegeExec{{PID: int64(pid), PIDVersion: 1, CDHash: strings.Repeat("6", 40), CSFlags: 0x2000001},
		{PID: int64(pid), PIDVersion: 2, CDHash: strings.Repeat("5", 40)}, {PID: int64(pid), PIDVersion: 3, CDHash: strings.Repeat("a", 40), CSFlags: 7}}
	if !reflect.DeepEqual(lp.RootExecs, want) || lp.RootExecsOmitted != 2 {
		t.Fatalf("exec chain %+v omitted %d, want %+v and 2", lp.RootExecs, lp.RootExecsOmitted, want)
	}
	v1 := Statement(Observation{Report: fixture(t, "plain.json"), Identity: testID}, testLaunch, testReceipt)
	if v1.Status != StatusObserved {
		t.Fatalf("the v1 report's statement is %q, want observed: the empty chain must come from the report, not a refusal", v1.Status)
	}
	if v1.RootExecs == nil || len(v1.RootExecs) != 0 {
		t.Fatalf("a v1 report's chain is %#v, want empty", v1.RootExecs)
	}
}

// The signing class is the node's reading of the running observer, never the
// report's: an observer that passed only the development requirement yields a
// development statement, and a report that claims a class is not a report.
func TestStatementTakesTheSigningClassFromTheNode(t *testing.T) {
	dev := Identity{CDHash: testCDHash, Signing: nodeevidence.ObserverSigningDevelopment}
	lp := Statement(Observation{Report: fixture(t, "plain.json"), Identity: dev}, testLaunch, testReceipt)
	if lp.Observer.Signing != nodeevidence.ObserverSigningDevelopment || len(nodeevidence.PrivilegeFailures(lp)) != 0 {
		t.Fatalf("a development observer's statement: %+v", lp.Observer)
	}
	raw, err := os.ReadFile(filepath.Join("testdata", "plain.json"))
	if err != nil {
		t.Fatal(err)
	}
	claim := strings.Replace(string(raw), "{", `{"signing":"developer-id",`, 1)
	if _, err := Parse(strings.NewReader(claim)); err == nil {
		t.Fatal("a report that names its own signing class parsed")
	}
}
