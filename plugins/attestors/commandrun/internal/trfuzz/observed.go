// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package trfuzz

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
)

// ParseObserved reads a command-run v0.2 attestation (a DSSE envelope with a
// base64 payload, or a bare predicate, or the sidecar trace document) and
// builds the Observed account the oracle compares against. It reads the
// interned tables once and resolves every per-process reference through them,
// so a path that only fanotify hashed (fanotifyOnlyDigests, no process open)
// is still counted as a material.
//
// It never infers success from a field's absence: a document it cannot parse
// into a predicate with a processes array is an error, not an empty Observed,
// because "the tracer recorded nothing" and "we failed to read the tracer's
// record" must not look alike to the oracle.
func ParseObserved(doc []byte) (Observed, error) {
	pred, err := extractPredicate(doc)
	if err != nil {
		return Observed{}, err
	}
	var obs Observed
	obs.Materials = map[string][]string{}
	obs.Execs = map[string][]string{}
	obs.Writes = map[string][]string{}

	// Backend + gaps from the trace summary. The trace may live inline in the
	// command-run attestation or in its sidecar; extractPredicate already
	// resolved whichever carries processes, and the summary rides with it.
	if pred.Summary != nil {
		obs.Backend = pred.Summary.Coverage.backend()
		for _, g := range pred.Summary.Coverage.gapKinds() {
			obs.Gaps = append(obs.Gaps, g)
		}
	}

	// A reference is a *int: an omitted or null id must read as absent, not
	// as index 0, or a missing digest would borrow the first table entry.
	sha := func(id *int) string {
		if id == nil || *id < 0 || *id >= len(pred.Digests) {
			return ""
		}
		return pred.Digests[*id].Digests["sha256"]
	}
	path := func(id *int) string {
		if id == nil || *id < 0 || *id >= len(pred.Paths) {
			return ""
		}
		return pred.Paths[*id]
	}

	for _, p := range pred.Processes {
		for _, f := range p.OpenedFiles {
			obs.Materials[path(f.PathID)] = append(obs.Materials[path(f.PathID)], sha(f.DigestID))
		}
		for _, f := range p.WrittenFiles {
			obs.Writes[path(f.PathID)] = append(obs.Writes[path(f.PathID)], sha(f.DigestID))
			obs.WritesRecorded++
		}
		if ep := path(p.ExecPathID); ep != "" {
			obs.Execs[ep] = append(obs.Execs[ep], sha(p.ProgramDigestID))
		}
	}
	// fanotifyOnlyDigests: a kernel-rooted digest with no recorded open. It
	// still proves the content was observed, so it counts as a material.
	if pred.Summary != nil {
		for pth, hex := range pred.Summary.FanotifyOnlyDigests {
			obs.Materials[pth] = append(obs.Materials[pth], hex)
		}
	}
	return obs, nil
}

// obsPredicate is the slice of the v0.2 predicate the oracle needs. It
// deliberately mirrors only the fields ParseObserved reads, so an unrelated
// schema addition elsewhere does not change what the fuzzer sees.
type obsPredicate struct {
	Summary   *obsSummary  `json:"summary"`
	Digests   []obsDigest  `json:"digests"`
	Paths     []string     `json:"paths"`
	Processes []obsProcess `json:"processes"`
}

type obsDigest struct {
	Digests map[string]string `json:"digests"`
}

type obsProcess struct {
	ExecPathID      *int         `json:"execPathId"`
	ProgramDigestID *int         `json:"programDigestId"`
	OpenedFiles     []obsFileRef `json:"openedFiles"`
	WrittenFiles    []obsFileRef `json:"writtenFiles"`
}

type obsFileRef struct {
	PathID   *int `json:"pathId"`
	DigestID *int `json:"digestId"`
}

type obsSummary struct {
	FanotifyOnlyDigests map[string]string `json:"fanotifyOnlyDigests"`
	Coverage            obsCoverage       `json:"coverage"`
}

type obsCoverage struct {
	Backend string   `json:"backend"`
	Gaps    []obsGap `json:"gaps"`
}

func (c obsCoverage) backend() string { return c.Backend }

func (c obsCoverage) gapKinds() []string {
	out := make([]string, 0, len(c.Gaps))
	for _, g := range c.Gaps {
		out = append(out, g.Kind)
	}
	return out
}

type obsGap struct {
	Kind  string `json:"kind"`
	Count uint64 `json:"count"`
}

// internalPredicate adapts obsPredicate to the fields ParseObserved uses, so
// the rest of the function reads one shape.
type internalPredicate struct {
	Summary   *obsSummary
	Digests   []obsDigest
	Paths     []string
	Processes []obsProcess
}

// extractPredicate pulls the command-run predicate out of whatever wrapper the
// caller handed us: a DSSE envelope ({payload: base64(statement)}), an
// in-toto statement ({predicate: {...}}), a bare predicate, or the trace
// sidecar. It returns the one that carries the processes array.
func extractPredicate(doc []byte) (internalPredicate, error) {
	// 1. DSSE envelope with a base64 payload.
	var env struct {
		Payload string `json:"payload"`
	}
	if json.Unmarshal(doc, &env) == nil && env.Payload != "" {
		if raw, err := base64.StdEncoding.DecodeString(env.Payload); err == nil {
			return extractPredicate(raw)
		}
	}
	// 2. in-toto statement wrapping a predicate, possibly with the
	// command-run attestations array (cilock nests several attestations under
	// predicate.attestations[].attestation).
	var stmt struct {
		Predicate struct {
			obsPredicate
			Attestations []struct {
				Type        string       `json:"type"`
				Attestation obsPredicate `json:"attestation"`
			} `json:"attestations"`
		} `json:"predicate"`
	}
	if json.Unmarshal(doc, &stmt) == nil {
		if len(stmt.Predicate.Processes) > 0 {
			return toInternal(stmt.Predicate.obsPredicate), nil
		}
		for _, a := range stmt.Predicate.Attestations {
			if len(a.Attestation.Processes) > 0 {
				return toInternal(a.Attestation), nil
			}
		}
	}
	// 3. a bare predicate (the trace sidecar, or an inline command-run body).
	var bare obsPredicate
	if json.Unmarshal(doc, &bare) == nil && len(bare.Processes) > 0 {
		return toInternal(bare), nil
	}
	return internalPredicate{}, fmt.Errorf("trfuzz: no command-run predicate with a processes array in %d bytes", len(doc))
}

func toInternal(p obsPredicate) internalPredicate {
	return internalPredicate{Summary: p.Summary, Digests: p.Digests, Paths: p.Paths, Processes: p.Processes}
}
