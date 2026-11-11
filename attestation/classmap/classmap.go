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

// Package classmap defines the class map: a list of glob patterns, each tied
// to one or more review classes. A change that touches a path a pattern matches
// belongs to that pattern's classes, and a policy step can be required only when
// a class is touched.
//
// This file holds the file format and its canonical digest. docs/class-map.md
// specifies both, and testdata/vectors.json pins them, so a second
// implementation can be checked against them.
package classmap

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Entry ties one glob pattern to the classes a matching path belongs to.
type Entry struct {
	Pattern string   `json:"pattern"`
	Classes []string `json:"classes"`
}

// ClassMap is the class map file: {"entries": [{"pattern": ..., "classes": [...]}]}.
type ClassMap struct {
	Entries []Entry `json:"entries"`
}

// Parse reads a class map file. It refuses an unknown member, data after the
// document and an empty class name, which is always a typo.
func Parse(data []byte) (ClassMap, error) {
	var m ClassMap
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return ClassMap{}, fmt.Errorf("class map: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return ClassMap{}, errors.New("class map: unexpected data after the document")
	}
	for i, e := range m.Entries {
		for _, c := range e.Classes {
			if c == "" {
				return ClassMap{}, fmt.Errorf("class map: entry %d (%q) has an empty class name", i, e.Pattern)
			}
		}
	}
	return m, nil
}

// Digest is the canonical digest of the map. See TupleDigest.
func (m ClassMap) Digest() string { return TupleDigest(m.Tuples()) }
