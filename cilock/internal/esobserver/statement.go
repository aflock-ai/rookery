// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package esobserver

import (
	"regexp"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

// Observation is what Run returns: the observer's report, and the cdhash the
// caller read from the running observer in the same codesign call that
// checked it (design section 7). The cdhash never comes from the report.
type Observation struct {
	Report Report
	CDHash string
}

var (
	versionRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	cdhashRe  = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// Statement is the launch-privilege/v1 predicate for one observed run
// (design section 6), bound to the receipt the run started under. The
// change rows lose their paths here: a path is agent-chosen bytes, and
// nothing agent-chosen enters a node-signed statement (ED5).
//
// A report Statement cannot carry exactly becomes status failed with zero
// counts, never a cleaner statement than the report: sequence numbers the
// observer did not track, a negative outlived count, a change row with no
// pid, or a version the schema refuses. An observed report with no cdhash
// read from the running observer is unavailable.
func Statement(obs Observation, launchID, receiptGitoid string) nodeevidence.LaunchPrivilege {
	r := obs.Report
	lp := nodeevidence.LaunchPrivilege{
		LaunchID: launchID, ReceiptGitoid: receiptGitoid, Status: r.Status,
		Observer: nodeevidence.PrivilegeObserver{Client: nodeevidence.ObserverClientDescendants},
		Changes:  []nodeevidence.PrivilegeChange{},
	}
	if r.Status != StatusObserved {
		if r.Status != StatusUnavailable {
			lp.Status = StatusFailed
		}
		return lp
	}
	switch {
	case !cdhashRe.MatchString(obs.CDHash):
		lp.Status = StatusUnavailable
		return lp
	case !r.SeqTracked, r.Outlived < 0, !versionRe.MatchString(r.ObserverVersion):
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
	lp.Observer.Version, lp.Observer.CDHash = r.ObserverVersion, obs.CDHash
	e := r.Events
	lp.Events = nodeevidence.PrivilegeEvents{Total: e.Total, Exec: e.Exec, Fork: e.Fork, Exit: e.Exit, SetID: e.SetID, Sudo: e.Sudo, Su: e.Su}
	lp.Seq = nodeevidence.PrivilegeSeq{FirstGlobal: r.FirstGlobalSeq, Dropped: r.Dropped, Gaps: r.Gaps, MinMessageVersion: r.MinMessageVersion}
	lp.Outlived, lp.LiveOverflow = uint64(r.Outlived), r.LiveOverflow // #nosec G115 -- refused above when negative
	lp.PrivilegeChanges, lp.ChangesOmitted, lp.Changes = r.PrivilegeChanges, r.ChangesOmitted, changes
	return lp
}
