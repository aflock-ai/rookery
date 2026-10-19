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

// Package testkit is the catalog verification SDK. It drives an attestor
// against a recorded FIXTURE and asserts the catalog's OUTPUT CONTRACT
// (predicate type, subjects, materials, products) — closing the loop so the
// catalog can't claim behavior the attestor doesn't have.
//
// It generalizes the per-attestor `//go:build validate` tests
// (steampipe_validate_test.go's fakeProducer pattern) into one reusable,
// always-run, hermetic harness: fixtures are committed recorded tool outputs,
// so no real tool or network is needed. testkit is the output-contract sibling
// of attestation/detection/detectiontest (which proves the detection gate).
package testkit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// ManifestFile is the per-fixture manifest filename.
const ManifestFile = "fixture.yaml"

// SchemaVersion is the supported fixture manifest version.
const SchemaVersion = "0.1"

// Setup modes — keyed to the attestor's RunType. This is what lets the
// verification loop cover ALL run-types, not just file-consuming attestors.
const (
	ModeProduct      = "product"      // PostProduct: inject input as a Product (fakeProducer)
	ModeWorkdir      = "workdir"      // Product/Material: materialize input tree into a temp workdir
	ModeEnv          = "env"          // PreMaterial/Material: set env vars (+ optional workdir)
	ModeCommand      = "command"      // Execute: run a deterministic command / replay a trace
	ModeAttestations = "attestations" // Verify: run over recorded input attestations + policy
	ModeHTTPMock     = "http-mock"    // cloud identity: serve a recorded metadata response
)

// Subject match modes.
const (
	MatchExact  = "exact"
	MatchPrefix = "prefix"
)

// manifest is the on-disk fixture.yaml shape.
type manifest struct {
	SchemaVersion string         `yaml:"schema_version"`
	Attestor      string         `yaml:"attestor"`
	Description   string         `yaml:"description"`
	Setup         setupSpec      `yaml:"setup"`
	Recording     *recordingSpec `yaml:"recording"`
	Expect        expectSpec     `yaml:"expect"`
}

// recordingSpec is the provenance of the REAL tool run that produced this
// fixture. The point of an attestation kit: a fixture isn't a hand-copied
// sample, it's the recorded output of a real run, with the tool version and
// binary digest captured so staleness is visible. `attestation` points at the
// real cilock attestation collection the run produced.
type recordingSpec struct {
	Tool         string   `yaml:"tool"`
	Version      string   `yaml:"version"`
	BinarySHA256 string   `yaml:"binary_sha256"`
	RecordedWith string   `yaml:"recorded_with"`
	Attestation  string   `yaml:"attestation"` // relative path to the recorded collection
	Argv         []string `yaml:"argv"`
	RecordedAt   string   `yaml:"recorded_at"`
}

// Recording is the resolved provenance of a fixture's real run.
type Recording struct {
	Tool            string
	Version         string
	BinarySHA256    string
	RecordedWith    string
	Argv            []string
	RecordedAt      string
	AttestationPath string // abs path to the recorded cilock attestation collection ("" if none)
}

type setupSpec struct {
	Mode     string            `yaml:"mode"`
	Input    string            `yaml:"input"`     // relative to the fixture dir; "" when none
	MimeType string            `yaml:"mime_type"` // injected Product mime (product mode)
	Env      map[string]string `yaml:"env"`       // env mode
	Workdir  []string          `yaml:"workdir"`   // workdir mode: files (relative) to materialize
	Options  map[string]any    `yaml:"options"`   // attestor-specific (e.g. steampipe sql/frontmatter)
	// CommandRun, product mode only: "recorded" places the recorded run's
	// command-run (its argv and exit status) in the replay context, for an
	// attestor that reads the wrapped command's exit status from the
	// collection. The only accepted value; see Fixture.CommandRun.
	CommandRun string `yaml:"command_run"`
	// MaterialsFrom, product mode only: a directory under the fixture (the
	// recording-input tree record.sh copies into the run's working directory)
	// whose files the replay materializes beside the product and records as
	// the run's materials, keyed by their path under it, as the material
	// attestor records the working directory before the command. For an
	// attestor that binds what it reports to ctx.Materials().
	MaterialsFrom string `yaml:"materials_from"`
}

// CommandRunRecorded is the only accepted setup.command_run value.
const CommandRunRecorded = "recorded"

// CommandRun is the wrapped command a fixture's replay context shows: the argv
// and exit status a command-run attestor observed. Loaded from the recorded
// collection (setup.command_run: recorded); nothing is executed on replay.
type CommandRun struct {
	Argv     []string
	ExitCode int
}

type expectSpec struct {
	PredicateType   string           `yaml:"predicate_type"`
	RunType         string           `yaml:"run_type"`
	Subjects        subjectsSpec     `yaml:"subjects"`
	Materials       []string         `yaml:"materials"` // subject/material keys (or prefixes) expected
	Products        []string         `yaml:"products"`
	Exit            *exitSpec        `yaml:"exit"`
	Golden          string           `yaml:"golden"` // relative golden predicate path; "" = assertion-only
	Redact          []string         `yaml:"redact"` // dotted paths zeroed before golden compare
	RecordedChanges []recordedChange `yaml:"recorded_changes"`
	// RecordedAdditions declare fields the attestor emits now that the real
	// recording predates. See recordedAddition.
	RecordedAdditions []recordedAddition `yaml:"recorded_additions"`
}

// recordedAddition is a field added to an attestor's output after its fixture
// was recorded from a real run. The path must be ABSENT from the recorded
// predicate, and the replay's value there must equal Value (a JSON text,
// compared exactly, arrays and objects allowed). Like recordedChange it edits
// only the in-memory expectation; the signed recording is untouched.
type recordedAddition struct {
	Path   string `yaml:"path"`
	Value  string `yaml:"value"`
	Reason string `yaml:"reason"`
}

// recordedChange is an explicit historical-output migration, NOT a new real
// recording or a volatile-field exemption. Only the expected recorded predicate
// is changed in memory after checking Before exactly. The full replay must equal
// that expectation, including After; signed source bytes and provenance remain
// untouched. Paths address object scalar leaves, never arrays or whole objects.
type recordedChange struct {
	Path   string    `yaml:"path"`
	Before yaml.Node `yaml:"before"`
	After  yaml.Node `yaml:"after"`
	Reason string    `yaml:"reason"`
}

func recordedScalar(n yaml.Node) (json.RawMessage, error) {
	if n.Kind != yaml.ScalarNode || (n.Tag != "!!str" && n.Tag != "!!bool" && n.Tag != "!!int" && n.Tag != "!!float" && n.Tag != "!!null") {
		return nil, fmt.Errorf("before and after must be explicit JSON scalars")
	}
	if n.Tag == "!!int" || n.Tag == "!!float" {
		// Keep the literal, not YAML's float64 approximation. Non-JSON numeric
		// spellings (hex, underscores, .inf, etc.) have no exact replay spelling.
		raw, err := json.Marshal(json.Number(n.Value))
		if err != nil {
			return nil, fmt.Errorf("recorded_changes numbers must use JSON numeric syntax: %w", err)
		}
		return raw, nil
	}
	var v any
	if err := n.Decode(&v); err != nil {
		return nil, err
	}
	return json.Marshal(v)
}

func validateRecordedChanges(e expectSpec) error {
	overlaps := func(a, b string) bool {
		return a == b || strings.HasPrefix(a, b+".") || strings.HasPrefix(b, a+".")
	}
	for i, change := range e.RecordedChanges {
		if strings.TrimSpace(change.Reason) == "" {
			return fmt.Errorf("recorded_changes[%d]: reason is required", i)
		}
		for _, part := range strings.Split(change.Path, ".") {
			if strings.TrimSpace(part) == "" || strings.ContainsAny(part, "[]") {
				return fmt.Errorf("recorded_changes[%d]: path must name an object scalar leaf", i)
			}
		}
		for _, node := range []yaml.Node{change.Before, change.After} {
			if _, err := recordedScalar(node); err != nil {
				return fmt.Errorf("recorded_changes[%d]: %w", i, err)
			}
		}
		for _, prev := range e.RecordedChanges[:i] {
			if overlaps(change.Path, prev.Path) {
				return fmt.Errorf("recorded_changes: overlapping paths %q and %q", change.Path, prev.Path)
			}
		}
		for _, redact := range e.Redact {
			if overlaps(change.Path, redact) {
				return fmt.Errorf("recorded_changes path %q overlaps redact %q", change.Path, redact)
			}
		}
	}
	for i, add := range e.RecordedAdditions {
		if strings.TrimSpace(add.Reason) == "" {
			return fmt.Errorf("recorded_additions[%d]: reason is required", i)
		}
		for _, part := range strings.Split(add.Path, ".") {
			if strings.TrimSpace(part) == "" || strings.ContainsAny(part, "[]") {
				return fmt.Errorf("recorded_additions[%d]: path must name an object member", i)
			}
		}
		if _, err := decodeExactJSON(json.RawMessage(add.Value)); err != nil {
			return fmt.Errorf("recorded_additions[%d]: value must be one JSON text: %w", i, err)
		}
		for _, change := range e.RecordedChanges {
			if overlaps(add.Path, change.Path) {
				return fmt.Errorf("recorded_additions path %q overlaps recorded_changes %q", add.Path, change.Path)
			}
		}
		for _, prev := range e.RecordedAdditions[:i] {
			if overlaps(add.Path, prev.Path) {
				return fmt.Errorf("recorded_additions: overlapping paths %q and %q", add.Path, prev.Path)
			}
		}
		for _, redact := range e.Redact {
			if overlaps(add.Path, redact) {
				return fmt.Errorf("recorded_additions path %q overlaps redact %q", add.Path, redact)
			}
		}
	}
	return nil
}

type subjectsSpec struct {
	Match string   `yaml:"match"` // exact | prefix (default prefix)
	Keys  []string `yaml:"keys"`
}

type exitSpec struct {
	OnNoEvidence  string `yaml:"on_no_evidence"`
	ErrorContains string `yaml:"error_contains"`
}

// Fixture is a loaded + validated fixture with paths resolved to absolute.
type Fixture struct {
	Name       string // fixture dir stem
	Dir        string // abs fixture dir
	Attestor   string
	Mode       string
	InputPath  string // abs; "" if no input file
	MimeType   string
	Env        map[string]string
	Workdir    []string // abs paths
	Options    map[string]any
	Expect     expectSpec
	GoldenPath string     // abs; "" if none
	Recording  *Recording // provenance of the real run; nil if the fixture was not recorded
	// CommandRun is the command-run the product-mode replay places before the
	// target (setup.command_run); nil means the context has none. A caller
	// must pass WithCommandRun to build it.
	CommandRun *CommandRun
	// MaterialsDir is setup.materials_from resolved to absolute; "" means the
	// replay context records no materials.
	MaterialsDir string
}

// LoadFixture parses <dir>/fixture.yaml, validates it, and resolves all
// referenced paths relative to dir. A returned error means the fixture is
// malformed — which the CI gate treats as a hard failure ("catalog data is
// verified").
func LoadFixture(dir string) (*Fixture, error) {
	// Resolve to absolute so every derived path (input, golden, recorded
	// attestation) survives the t.Chdir the product-mode driver performs.
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	mpath := filepath.Join(dir, ManifestFile)
	raw, err := os.ReadFile(mpath) //nolint:gosec // dir comes from the catalog/test harness, not user input
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", mpath, err)
	}
	var m manifest
	if err := yaml.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("%s: parse: %w", mpath, err)
	}
	if m.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("%s: schema_version %q unsupported (want %q)", mpath, m.SchemaVersion, SchemaVersion)
	}
	if strings.TrimSpace(m.Attestor) == "" {
		return nil, fmt.Errorf("%s: attestor is required", mpath)
	}
	if !isKnownMode(m.Setup.Mode) {
		return nil, fmt.Errorf("%s: setup.mode %q is not one of product|workdir|env|command|attestations|http-mock", mpath, m.Setup.Mode)
	}
	if strings.TrimSpace(m.Expect.PredicateType) == "" {
		return nil, fmt.Errorf("%s: expect.predicate_type is required", mpath)
	}
	if err := validateRecordedChanges(m.Expect); err != nil {
		return nil, fmt.Errorf("%s: %w", mpath, err)
	}
	if len(m.Expect.RecordedChanges) > 0 && (m.Recording == nil || m.Recording.Attestation == "" || m.Expect.Exit != nil) {
		return nil, fmt.Errorf("%s: recorded_changes requires a recording and a non-exit predicate comparison", mpath)
	}
	switch m.Expect.Subjects.Match {
	case "", MatchExact, MatchPrefix:
	default:
		return nil, fmt.Errorf("%s: expect.subjects.match %q must be exact|prefix", mpath, m.Expect.Subjects.Match)
	}

	fx := &Fixture{
		Name:     filepath.Base(dir),
		Dir:      dir,
		Attestor: m.Attestor,
		Mode:     m.Setup.Mode,
		MimeType: m.Setup.MimeType,
		Env:      m.Setup.Env,
		Options:  m.Setup.Options,
		Expect:   m.Expect,
	}
	if m.Setup.Input != "" {
		fx.InputPath = filepath.Join(dir, m.Setup.Input)
		if !isFixtureFile(dir, fx.InputPath) {
			return nil, fmt.Errorf("%s: setup.input %q is not a regular file reached without a symlink (missing, or through a symlink)", mpath, m.Setup.Input)
		}
	}
	for _, w := range m.Setup.Workdir {
		p := filepath.Join(dir, w)
		if !isFixtureFile(dir, p) {
			return nil, fmt.Errorf("%s: setup.workdir %q is not a regular file reached without a symlink (missing, or through a symlink)", mpath, w)
		}
		fx.Workdir = append(fx.Workdir, p)
	}
	if m.Expect.Golden != "" {
		fx.GoldenPath = filepath.Join(dir, m.Expect.Golden)
		// A golden may not exist yet (-catalog.update writes it), but it may
		// never be written or read through a symlink.
		if _, err := os.Lstat(fx.GoldenPath); err == nil && !isFixtureFile(dir, fx.GoldenPath) {
			return nil, fmt.Errorf("%s: expect.golden %q is not a regular file reached without a symlink", mpath, m.Expect.Golden)
		} else if err != nil {
			if parent, ok := withoutSymlink(dir, filepath.Dir(fx.GoldenPath)); !ok || !parent.IsDir() {
				return nil, fmt.Errorf("%s: expect.golden %q would be written through a symlink", mpath, m.Expect.Golden)
			}
		}
	}
	if fx.MimeType == "" {
		fx.MimeType = "application/json"
	}
	if fx.Expect.Subjects.Match == "" {
		fx.Expect.Subjects.Match = MatchPrefix
	}
	if m.Recording != nil {
		fx.Recording = &Recording{
			Tool:         m.Recording.Tool,
			Version:      m.Recording.Version,
			BinarySHA256: m.Recording.BinarySHA256,
			RecordedWith: m.Recording.RecordedWith,
			Argv:         m.Recording.Argv,
			RecordedAt:   m.Recording.RecordedAt,
		}
		if m.Recording.Attestation != "" {
			fx.Recording.AttestationPath = filepath.Join(dir, m.Recording.Attestation)
			if !isFixtureFile(dir, fx.Recording.AttestationPath) {
				return nil, fmt.Errorf("%s: recording.attestation %q is not a regular file reached without a symlink (missing, or through a symlink)", mpath, m.Recording.Attestation)
			}
		}
	}
	if m.Setup.MaterialsFrom != "" {
		if m.Setup.Mode != ModeProduct {
			return nil, fmt.Errorf("%s: setup.materials_from: only product mode records materials in the replay context (mode is %q)", mpath, m.Setup.Mode)
		}
		fx.MaterialsDir = filepath.Join(dir, m.Setup.MaterialsFrom)
		if !isRealSubdir(dir, fx.MaterialsDir) {
			return nil, fmt.Errorf("%s: setup.materials_from %q is not a directory under the fixture (a symlink anywhere under the fixture is refused)", mpath, m.Setup.MaterialsFrom)
		}
	}
	if m.Setup.CommandRun != "" {
		cr, err := loadRecordedCommandRun(m.Setup, fx.Recording)
		if err != nil {
			return nil, fmt.Errorf("%s: setup.command_run: %w", mpath, err)
		}
		fx.CommandRun = cr
	}
	return fx, nil
}

// isRealSubdir reports whether sub is a directory strictly under dir reached
// through no symlink below dir. A symlinked component would let the replay
// read a tree the fixture does not contain, and filepath.WalkDir does not
// follow a symlinked root, so the replay would see no materials at all.
func isRealSubdir(dir, sub string) bool {
	rel, err := filepath.Rel(dir, sub)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	info, ok := withoutSymlink(dir, sub)
	return ok && info.IsDir()
}

// withoutSymlink lstats p, a path the fixture at dir names, when every
// component of it past dir is a real entry: p resolves to exactly the path
// spelled from dir's own resolution, so no symlink was followed on the way.
// Every path a fixture names (its input, workdir files, recorded attestation,
// golden, materials and http-mock responses) must be one: a symlink would
// replay bytes the fixture does not contain, or write a golden through to
// somewhere else. A fixture may still name a sibling's file ("../other/x"),
// as some share their recorded input.
func withoutSymlink(dir, p string) (os.FileInfo, bool) {
	rel, err := filepath.Rel(dir, p)
	if err != nil {
		return nil, false
	}
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, false
	}
	realP, err := filepath.EvalSymlinks(p)
	if err != nil || realP != filepath.Join(realDir, rel) {
		return nil, false
	}
	info, err := os.Lstat(p)
	return info, err == nil
}

// isFixtureFile reports whether p is a regular file the fixture at dir names
// without following a symlink.
func isFixtureFile(dir, p string) bool {
	info, ok := withoutSymlink(dir, p)
	return ok && info.Mode().IsRegular()
}

// readFixturePath reads a file the fixture names, refusing anything
// isFixtureFile refuses.
func readFixturePath(dir, p string) ([]byte, error) {
	if !isFixtureFile(dir, p) {
		return nil, fmt.Errorf("%s is not a regular file the fixture %s names without a symlink", p, dir)
	}
	return os.ReadFile(p) //nolint:gosec // checked to be a regular file reached without a symlink
}

// loadRecordedCommandRun resolves setup.command_run to the command-run the
// recorded collection holds. Every failure is a load error: a fixture that
// asks for the recorded exit status and cannot have it must not replay
// without one (the attestor would then refuse for the wrong reason, or a
// harness would paper over the gap).
func loadRecordedCommandRun(setup setupSpec, rec *Recording) (*CommandRun, error) {
	if setup.CommandRun != CommandRunRecorded {
		return nil, fmt.Errorf("%q is not supported (the only value is %q)", setup.CommandRun, CommandRunRecorded)
	}
	if setup.Mode != ModeProduct {
		return nil, fmt.Errorf("only product mode places a command-run in the replay context (mode is %q)", setup.Mode)
	}
	if rec == nil || rec.AttestationPath == "" {
		return nil, fmt.Errorf("%q needs recording.attestation, the collection the command-run is read from", CommandRunRecorded)
	}
	ra, err := loadRecordedAttestation(rec.AttestationPath)
	if err != nil {
		return nil, fmt.Errorf("load %s: %w", rec.AttestationPath, err)
	}
	if len(ra.Argv) == 0 || ra.ExitCode == nil {
		return nil, fmt.Errorf("%s has no command-run with a cmd and an exitcode", rec.AttestationPath)
	}
	return &CommandRun{Argv: ra.Argv, ExitCode: *ra.ExitCode}, nil
}

// LoadFixtures loads every <root>/*/fixture.yaml. Used by the harness to walk
// a plugin's testdata/fixtures/ directory.
func LoadFixtures(root string) ([]*Fixture, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var out []*Fixture
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(root, e.Name())
		if _, err := os.Stat(filepath.Join(dir, ManifestFile)); err != nil {
			continue // not a fixture dir
		}
		fx, err := LoadFixture(dir)
		if err != nil {
			return nil, err
		}
		out = append(out, fx)
	}
	return out, nil
}

func isKnownMode(m string) bool {
	switch m {
	case ModeProduct, ModeWorkdir, ModeEnv, ModeCommand, ModeAttestations, ModeHTTPMock:
		return true
	}
	return false
}
