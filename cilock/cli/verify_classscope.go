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

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/aflock-ai/rookery/attestation/classmap"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/cilock/internal/options"
)

const (
	classMapFileLimit      = 1 << 20
	changedPathsFileLimit  = 64 << 20
	classScopeFlagsMessage = "--class-map needs the change list: give --changed-paths (derived from the local git repository) or --unverified-changed-paths FILE"
	bothChangeFlagsMessage = "--changed-paths and --unverified-changed-paths are mutually exclusive: a derived change list and a caller-supplied one cannot be combined"
	baseRefMessage         = "--base-ref only applies with --changed-paths"
	unverifiedWarning      = "UNVERIFIED change list: --unverified-changed-paths reads the changed paths from a file the party being verified can write, so it cannot establish which class-scoped steps are required. Use --changed-paths to derive the list from the commits being verified. The verify result records changeList.source=unverified"
)

// warnUnverifiedChangeList is a variable so a test can capture the warning.
var warnUnverifiedChangeList = func(msg string) { log.Warn(msg) }

// classScopeFromFlags builds the class scope the policy engine needs from the
// class map and the change list. --changed-paths derives the list from the
// local git repository (base = merge-base of HEAD and --base-ref); the file
// form is only reachable through --unverified-changed-paths, which warns and
// is recorded in the returned report. No flag set returns nil: a policy with
// class-scoped steps is then refused by the engine, never read as "no classes
// touched". A map or file that cannot be read or parsed fails the verify; a
// derived list that cannot be read in full is incomplete, so every class applies.
func classScopeFromFlags(ctx context.Context, vo options.VerifyOptions) (*policy.ClassScope, *ChangeListReport, error) {
	if err := checkClassScopeFlags(vo); err != nil {
		return nil, nil, err
	}
	if vo.ClassMapPath == "" && !vo.ChangedPaths && vo.UnverifiedChangedPathsPath == "" {
		return nil, nil, nil
	}
	mapBytes, err := readLimitedFile(vo.ClassMapPath, classMapFileLimit)
	if err != nil {
		return nil, nil, fmt.Errorf("--class-map: %w", err)
	}
	m, err := classmap.Parse(mapBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("--class-map %s: %w", vo.ClassMapPath, err)
	}
	observed, report, err := changeListFromFlags(ctx, vo)
	if err != nil {
		return nil, nil, err
	}
	c := m.Classify(observed)
	return &policy.ClassScope{Classes: c.Classes, Incomplete: c.Incomplete, MapDigest: c.MapDigest}, report, nil
}

// checkClassScopeFlags refuses the flag combinations that would let a
// caller-supplied list stand in for a derived one, or name no change list.
func checkClassScopeFlags(vo options.VerifyOptions) error {
	haveList := vo.ChangedPaths || vo.UnverifiedChangedPathsPath != ""
	switch {
	case vo.ChangedPaths && vo.UnverifiedChangedPathsPath != "":
		return errors.New(bothChangeFlagsMessage)
	case vo.BaseRef != "" && !vo.ChangedPaths:
		return errors.New(baseRefMessage)
	case vo.ClassMapPath == "" && haveList:
		return errors.New("--changed-paths and --unverified-changed-paths need --class-map")
	case vo.ClassMapPath != "" && !haveList:
		return errors.New(classScopeFlagsMessage)
	}
	return nil
}

// changeListFromFlags derives the change list from git (--changed-paths) or
// reads the caller's file (--unverified-changed-paths, with a warning).
func changeListFromFlags(ctx context.Context, vo options.VerifyOptions) (classmap.Observed, *ChangeListReport, error) {
	if vo.ChangedPaths {
		baseRef := vo.BaseRef
		if baseRef == "" {
			baseRef, _ = defaultBaseRef(ctx, ".")
		}
		observed, report := deriveChangedPaths(ctx, ".", baseRef, vo.AdditionalSubjects)
		if report.Reason != "" {
			log.Warnf("--changed-paths: change list incomplete, every class applies: %s (pass --base-ref to name the base)", report.Reason)
		}
		return observed, report, nil
	}
	warnUnverifiedChangeList(unverifiedWarning)
	var observed classmap.Observed
	changeBytes, err := readLimitedFile(vo.UnverifiedChangedPathsPath, changedPathsFileLimit)
	if err != nil {
		return observed, nil, fmt.Errorf("--unverified-changed-paths: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(changeBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&observed); err != nil {
		return observed, nil, fmt.Errorf("--unverified-changed-paths %s: %w", vo.UnverifiedChangedPathsPath, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return observed, nil, fmt.Errorf("--unverified-changed-paths %s: unexpected data after the document", vo.UnverifiedChangedPathsPath)
	}
	return observed, &ChangeListReport{Source: ChangeListUnverified, Complete: observed.Complete, Count: len(observed.Changes)}, nil
}

func readLimitedFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // an operator-supplied path
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return data, nil
}

// logClassScope records which class decided which steps ran: the map digest,
// the classes touched, and the steps that were evaluated.
func logClassScope(scope *policy.ClassScope, report *ChangeListReport, evaluated map[string]policy.StepResult) {
	if scope == nil {
		return
	}
	steps := make([]string, 0, len(evaluated))
	for name := range evaluated {
		steps = append(steps, name)
	}
	sort.Strings(steps)
	source := ""
	if report != nil {
		source = report.Source
		if report.Base != "" {
			source += " " + report.Base + ".." + report.Head
		}
	}
	log.Infof("class scope: map %s, change list %s, classes %v, incomplete %t, steps evaluated %v", scope.MapDigest, source, scope.Classes, scope.Incomplete, steps)
}
