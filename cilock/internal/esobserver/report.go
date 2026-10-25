// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// Package esobserver reads the report of a macOS Endpoint Security observer
// that watched one boxed run, and decides whether it observed the run with
// no privilege change (docs/design/planned/macos-es-observer.md in the judge
// repository). The observer itself is not here: cilock knows it only by the
// report below and, once it runs one, by its code signature.
//
// Experimental: nothing calls it yet.
package esobserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
)

// MaxChanges bounds Report.Changes; ChangesOmitted counts the rest.
const MaxChanges = 64

// MaxRootExecs bounds Report.RootExecs; RootExecsOmitted counts the rest.
const MaxRootExecs = 16

// maxReport bounds one report line: 64 rows of a 1 KiB path plus the counts.
const maxReport = 128 << 10

// v2Members are the members wire version 2 adds. A version 1 report carries
// none of them; a version 2 report carries all of them.
var v2Members = map[string]bool{"root_execs": true, "root_execs_omitted": true}

// Report statuses. Only observed can pass.
const (
	StatusObserved    = "observed"
	StatusUnavailable = "unavailable"
	StatusFailed      = "failed"
)

// Change kinds, a closed set.
var changeKinds = map[string]bool{"exec": true, "creds": true, "su": true, "sudo": true}

// IDs are the four ids of a process's audit token.
type IDs struct {
	RUID uint32 `json:"ruid"`
	EUID uint32 `json:"euid"`
	RGID uint32 `json:"rgid"`
	EGID uint32 `json:"egid"`
}

// Events are exact counts of what the observer handled.
type Events struct {
	Total uint64 `json:"total"`
	Exec  uint64 `json:"exec"`
	Fork  uint64 `json:"fork"`
	Exit  uint64 `json:"exit"`
	SetID uint64 `json:"setid"`
	Sudo  uint64 `json:"sudo"`
	Su    uint64 `json:"su"`
	Other uint64 `json:"other"`
}

// Change is one message from a process whose ids left the baseline, a
// changed exec target, or a successful su or sudo. Path is the image the
// observer saw; it is agent-chosen and never leaves this package signed.
type Change struct {
	Kind       string `json:"kind"`
	PID        int    `json:"pid"`
	PIDVersion uint32 `json:"pidversion"`
	IDs
	Path string `json:"path"`
}

// RootExec is one exec of the root, the process the observer spawned, as
// NOTIFY_EXEC reported its target: the pid and pidversion after the exec,
// the new image's cdhash (40 lowercase hex; ES reports zeros for an image
// with no code signature) and its codesigning flags (macos-es-observer.md
// section 13.3, step 5e3).
type RootExec struct {
	PID        int    `json:"pid"`
	PIDVersion uint32 `json:"pidversion"`
	CDHash     string `json:"cdhash"`
	CSFlags    uint32 `json:"cs_flags"`
}

// Report is wire version 1 (design section 8) or 2, which adds the root's
// exec chain: RootExecs in order, at most MaxRootExecs, and RootExecsOmitted.
// A version 1 report leaves both zero.
type Report struct {
	V                 int        `json:"v"`
	Observer          string     `json:"observer"`
	ObserverVersion   string     `json:"observer_version"`
	Client            string     `json:"client"`
	Status            string     `json:"status"`
	Reason            string     `json:"reason"`
	Baseline          IDs        `json:"baseline"`
	RootPID           int        `json:"root_pid"`
	ExitStatus        int        `json:"exit_status"`
	Events            Events     `json:"events"`
	MinMessageVersion uint64     `json:"min_message_version"`
	SeqTracked        bool       `json:"seq_tracked"`
	FirstGlobalSeq    uint64     `json:"first_global_seq"`
	Dropped           uint64     `json:"dropped"`
	Gaps              uint64     `json:"gaps"`
	Outlived          int        `json:"outlived"`
	LiveOverflow      bool       `json:"live_overflow"`
	PrivilegeChanges  uint64     `json:"privilege_changes"`
	ChangesOmitted    uint64     `json:"changes_omitted"`
	Changes           []Change   `json:"changes"`
	RootExecs         []RootExec `json:"root_execs"`
	RootExecsOmitted  uint64     `json:"root_execs_omitted"`
}

// Parse reads exactly one report object. It refuses another version, an
// unknown field, a missing or null member at any depth, trailing data, a
// status or change kind outside its set, and counts that do not add up, so
// a malformed report is never read as a clean one: in Go a missing count
// decodes as 0, which reads as "nothing dropped, nothing changed".
func Parse(r io.Reader) (Report, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxReport+1))
	if err != nil {
		return Report{}, fmt.Errorf("esobserver: read report: %w", err)
	}
	if len(b) > maxReport {
		return Report{}, errors.New("esobserver: report exceeds its size bound")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		return Report{}, fmt.Errorf("esobserver: parse report: %w", err)
	}
	// A second value of any kind, or a stray delimiter, is trailing data.
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return Report{}, errors.New("esobserver: data after the report")
	}
	skip, err := versionMembers(raw)
	if err != nil {
		return Report{}, err
	}
	if err := requireFields(raw, reflect.TypeOf(Report{}), "report", skip); err != nil {
		return Report{}, err
	}
	strict := json.NewDecoder(bytes.NewReader(raw))
	strict.DisallowUnknownFields()
	var rep Report
	if err := strict.Decode(&rep); err != nil {
		return Report{}, fmt.Errorf("esobserver: parse report: %w", err)
	}
	return rep, rep.validate()
}

// versionMembers reads the report's version and returns the members it
// must not carry: the v2 members in a version 1 report, which it refuses if
// present. Any other version is left to validate.
func versionMembers(raw json.RawMessage) (map[string]bool, error) {
	m, err := members(raw, "report")
	if err != nil {
		return nil, err
	}
	var v int
	if err := json.Unmarshal(m["v"], &v); err != nil || v != 1 {
		return nil, nil //nolint:nilerr // not version 1: every member is required, and validate checks v
	}
	for name := range v2Members {
		if _, ok := m[name]; ok {
			return nil, fmt.Errorf("esobserver: a version 1 report has member %q", name)
		}
	}
	return v2Members, nil
}

// requireFields refuses a value of type t whose JSON lacks a member t names,
// or holds null for one, at any depth: objects, arrays of objects, and the
// members an embedded struct contributes. skip names top-level members a
// version does not carry.
func requireFields(raw json.RawMessage, t reflect.Type, at string, skip map[string]bool) error {
	switch t.Kind() {
	case reflect.Struct:
		m, err := members(raw, at)
		if err != nil {
			return err
		}
		names := map[string]bool{}
		jsonNames(t, names)
		// encoding/json matches names without case and keeps the last of a
		// repeated one, so "dropped":1,"DROPPED":0 would read as 0 dropped.
		for name := range m {
			if !names[name] {
				return fmt.Errorf("esobserver: %s has member %q, which is not one of its names exactly", at, name)
			}
		}
		return requireMembers(m, t, at, skip)
	case reflect.Slice:
		var xs []json.RawMessage
		if err := json.Unmarshal(raw, &xs); err != nil || xs == nil {
			return fmt.Errorf("esobserver: %s is not an array", at)
		}
		for i, x := range xs {
			if err := requireFields(x, t.Elem(), fmt.Sprintf("%s[%d]", at, i), nil); err != nil {
				return err
			}
		}
	}
	return nil
}

// jsonNames adds t's JSON member names to names, embedded structs' included.
func jsonNames(t reflect.Type, names map[string]bool) {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.Anonymous {
			jsonNames(f.Type, names)
			continue
		}
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		names[name] = true
	}
}

// members reads one JSON object's members, refusing a name that appears twice.
func members(raw json.RawMessage, at string) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return nil, fmt.Errorf("esobserver: %s is not an object", at)
	}
	m := map[string]json.RawMessage{}
	for d.More() {
		tok, err := d.Token()
		if err != nil {
			return nil, fmt.Errorf("esobserver: %s: %w", at, err)
		}
		name, _ := tok.(string)
		var v json.RawMessage
		if err := d.Decode(&v); err != nil {
			return nil, fmt.Errorf("esobserver: %s.%s: %w", at, name, err)
		}
		if _, dup := m[name]; dup {
			return nil, fmt.Errorf("esobserver: %s has member %q twice", at, name)
		}
		m[name] = v
	}
	return m, nil
}

func requireMembers(m map[string]json.RawMessage, t reflect.Type, at string, skip map[string]bool) error {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.Anonymous {
			if err := requireMembers(m, f.Type, at, nil); err != nil {
				return err
			}
			continue
		}
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if skip[name] {
			continue
		}
		v, ok := m[name]
		if !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return fmt.Errorf("esobserver: %s.%s is missing or null", at, name)
		}
		if err := requireFields(v, f.Type, at+"."+name, nil); err != nil {
			return err
		}
	}
	return nil
}

func (r Report) validate() error {
	switch {
	case r.V != 1 && r.V != 2:
		return fmt.Errorf("esobserver: report version %d, want 1 or 2", r.V)
	case r.Observer != "cilock-esobs" || r.Client != "descendants":
		return fmt.Errorf("esobserver: report from %q client %q, want cilock-esobs descendants", r.Observer, r.Client)
	case r.Status != StatusObserved && r.Status != StatusUnavailable && r.Status != StatusFailed:
		return fmt.Errorf("esobserver: report status %q", r.Status)
	case len(r.Changes) > MaxChanges:
		return fmt.Errorf("esobserver: %d change rows, the bound is %d", len(r.Changes), MaxChanges)
	// Subtract, never add: a huge changes_omitted would wrap a sum to match.
	case uint64(len(r.Changes)) > r.PrivilegeChanges || r.PrivilegeChanges-uint64(len(r.Changes)) != r.ChangesOmitted:
		return fmt.Errorf("esobserver: %d rows plus %d omitted is not the %d changes counted", len(r.Changes), r.ChangesOmitted, r.PrivilegeChanges)
	}
	for _, c := range r.Changes {
		if !changeKinds[c.Kind] {
			return fmt.Errorf("esobserver: change kind %q", c.Kind)
		}
	}
	return r.validateRootExecs()
}

// validateRootExecs holds the chain to its bound, to the exec count, and to
// the root: every row is the root pid's, each cdhash 40 lowercase hex.
func (r Report) validateRootExecs() error {
	n := uint64(len(r.RootExecs))
	switch {
	case n > MaxRootExecs:
		return fmt.Errorf("esobserver: %d root exec rows, the bound is %d", n, MaxRootExecs)
	// Subtract, never add, as for changes.
	case n > r.Events.Exec || r.RootExecsOmitted > r.Events.Exec-n:
		return fmt.Errorf("esobserver: %d root exec rows plus %d omitted exceed the %d execs counted", n, r.RootExecsOmitted, r.Events.Exec)
	}
	for _, e := range r.RootExecs {
		if e.PID != r.RootPID {
			return fmt.Errorf("esobserver: a root exec row names pid %d, not the root %d", e.PID, r.RootPID)
		}
		if !isCDHash(e.CDHash) {
			return fmt.Errorf("esobserver: root exec cdhash %q is not 40 lowercase hex", e.CDHash)
		}
	}
	return nil
}

func isCDHash(s string) bool {
	if len(s) != 40 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Failures is every reason the report does not show an observed run with no
// privilege change, each naming its field (design section 6). Empty means it
// does. Nothing absent or unread is ever a pass.
func (r Report) Failures() []string {
	var f []string
	add := func(format string, a ...any) { f = append(f, fmt.Sprintf(format, a...)) }
	if r.Status != StatusObserved {
		add("status %s: %s", r.Status, r.Reason)
		return f
	}
	if !r.SeqTracked || r.MinMessageVersion < 4 {
		add("sequence numbers not tracked (min message version %d)", r.MinMessageVersion)
	}
	if r.FirstGlobalSeq != 0 || r.Dropped != 0 {
		add("events dropped: first global sequence %d, %d dropped", r.FirstGlobalSeq, r.Dropped)
	}
	if r.Events.Exec == 0 || r.Events.Fork == 0 {
		add("empty stream: %d execs, %d forks", r.Events.Exec, r.Events.Fork)
	}
	if r.Outlived != 0 || r.LiveOverflow {
		add("%d processes outlived the run (overflow %t)", r.Outlived, r.LiveOverflow)
	}
	if r.PrivilegeChanges != 0 {
		add("%d privilege changes", r.PrivilegeChanges)
	}
	return f
}
