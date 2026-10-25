// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package esobserver

import (
	"regexp"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

// Identity is what the node read from the running observer in the check
// that admitted it: its cdhash (design section 7) and the signing class of
// the requirement it satisfied (macos-alps2-es-appattest.md section 5).
// Neither ever comes from the report.
type Identity struct {
	CDHash  string
	Signing string
}

// Observation is what Run returns: the observer's report, and the identity
// the caller read from the running observer.
type Observation struct {
	Report Report
	Identity
}

var (
	versionRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	cdhashRe  = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// Statement is the launch-privilege/v2 predicate for one observed run
// (design section 6), bound to the receipt the run started under. The
// change rows lose their paths here: a path is agent-chosen bytes, and
// nothing agent-chosen enters a node-signed statement (ED5).
//
// A report Statement cannot carry exactly becomes status failed with zero
// counts, never a cleaner statement than the report: sequence numbers the
// observer did not track, a negative outlived count, no root pid, a change row with no
// pid, or a version the schema refuses. An observed report with no cdhash or
// signing class read from the running observer is unavailable.
func Statement(obs Observation, launchID, receiptGitoid string) nodeevidence.LaunchPrivilege {
	r := obs.Report
	lp := nodeevidence.LaunchPrivilege{
		LaunchID: launchID, ReceiptGitoid: receiptGitoid, Status: r.Status,
		Observer: nodeevidence.PrivilegeObserver{Client: nodeevidence.ObserverClientDescendants},
		Changes:  []nodeevidence.PrivilegeChange{}, RootExecs: []nodeevidence.PrivilegeExec{},
	}
	if r.Status != StatusObserved {
		if r.Status != StatusUnavailable {
			lp.Status = StatusFailed
		}
		return lp
	}
	switch {
	case !cdhashRe.MatchString(obs.CDHash),
		obs.Signing != nodeevidence.ObserverSigningDeveloperID && obs.Signing != nodeevidence.ObserverSigningDevelopment:
		lp.Status = StatusUnavailable
		return lp
	case !r.SeqTracked, r.Outlived < 0, !versionRe.MatchString(r.ObserverVersion), r.RootPID < 1,
		len(r.RootExecs) > nodeevidence.MaxRootExecs:
		lp.Status = StatusFailed
		return lp
	}
	changes := make([]nodeevidence.PrivilegeChange, 0, len(r.Changes))
	for _, c := range r.Changes {
		if c.PID < 1 {
			lp.Status = StatusFailed
			return lp
		}
		changes = append(changes, nodeevidence.PrivilegeChange{Kind: c.Kind, PID: int64(c.PID), PIDVersion: c.PIDVersion,
			RUID: c.RUID, EUID: c.EUID, RGID: c.RGID, EGID: c.EGID})
	}
	lp.Observer.Version, lp.Observer.CDHash, lp.Observer.Signing = r.ObserverVersion, obs.CDHash, obs.Signing
	e := r.Events
	lp.Events = nodeevidence.PrivilegeEvents{Total: e.Total, Exec: e.Exec, Fork: e.Fork, Exit: e.Exit, SetID: e.SetID, Sudo: e.Sudo, Su: e.Su}
	lp.Seq = nodeevidence.PrivilegeSeq{FirstGlobal: r.FirstGlobalSeq, Dropped: r.Dropped, Gaps: r.Gaps, MinMessageVersion: r.MinMessageVersion}
	lp.Outlived, lp.LiveOverflow = uint64(r.Outlived), r.LiveOverflow // #nosec G115 -- refused above when negative
	lp.PrivilegeChanges, lp.ChangesOmitted, lp.Changes = r.PrivilegeChanges, r.ChangesOmitted, changes
	// The process the observer spawned; B5 holds it to job.agent_pid.
	lp.RootPID = int64(r.RootPID)
	// Its exec chain (report v2; a v1 report has none, which B5 never
	// credits); B5 holds its last row to job.agent_cdhash.
	for _, x := range r.RootExecs {
		lp.RootExecs = append(lp.RootExecs, nodeevidence.PrivilegeExec{PID: int64(x.PID), PIDVersion: x.PIDVersion, CDHash: x.CDHash, CSFlags: x.CSFlags})
	}
	lp.RootExecsOmitted = r.RootExecsOmitted
	return lp
}
