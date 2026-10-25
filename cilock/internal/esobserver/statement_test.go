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
			if lp.Status == StatusObserved || lp.Events != (nodeevidence.PrivilegeEvents{}) || len(lp.Changes) != 0 || lp.Changes == nil || lp.RootPID != 0 {
				t.Fatalf("want a blank statement that is not observed, got %+v", lp)
			}
		})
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
