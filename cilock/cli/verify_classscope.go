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
	classScopeFlagsMessage = "--class-map and --changed-paths must be given together"
)

// classScopeFromFlags reads the class map and the change list and returns the
// class scope the policy engine needs. Neither flag set returns nil: a policy
// with class-scoped steps is then refused by the engine, never read as "no
// classes touched". Either file that cannot be read or parsed fails the verify.
func classScopeFromFlags(vo options.VerifyOptions) (*policy.ClassScope, error) {
	if vo.ClassMapPath == "" && vo.ChangedPathsPath == "" {
		return nil, nil
	}
	if vo.ClassMapPath == "" || vo.ChangedPathsPath == "" {
		return nil, errors.New(classScopeFlagsMessage)
	}
	mapBytes, err := readLimitedFile(vo.ClassMapPath, classMapFileLimit)
	if err != nil {
		return nil, fmt.Errorf("--class-map: %w", err)
	}
	m, err := classmap.Parse(mapBytes)
	if err != nil {
		return nil, fmt.Errorf("--class-map %s: %w", vo.ClassMapPath, err)
	}
	changeBytes, err := readLimitedFile(vo.ChangedPathsPath, changedPathsFileLimit)
	if err != nil {
		return nil, fmt.Errorf("--changed-paths: %w", err)
	}
	var observed classmap.Observed
	dec := json.NewDecoder(bytes.NewReader(changeBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&observed); err != nil {
		return nil, fmt.Errorf("--changed-paths %s: %w", vo.ChangedPathsPath, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("--changed-paths %s: unexpected data after the document", vo.ChangedPathsPath)
	}
	c := m.Classify(observed)
	return &policy.ClassScope{Classes: c.Classes, Incomplete: c.Incomplete, MapDigest: c.MapDigest}, nil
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
func logClassScope(scope *policy.ClassScope, evaluated map[string]policy.StepResult) {
	if scope == nil {
		return
	}
	steps := make([]string, 0, len(evaluated))
	for name := range evaluated {
		steps = append(steps, name)
	}
	sort.Strings(steps)
	log.Infof("class scope: map %s, classes %v, incomplete %t, steps evaluated %v", scope.MapDigest, scope.Classes, scope.Incomplete, steps)
}
