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

package runnersock

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

// EnrollmentDir holds one file per enrolled runner unit (§5.3).
const EnrollmentDir = "/etc/cilockd/runners"

// Enrollment names the runner unit whose main process may connect. Local
// root can enroll a unit; it cannot make it a builder, which is the grant's.
type Enrollment struct {
	Unit string `json:"unit"`
}

var unitName = regexp.MustCompile(`^[A-Za-z0-9:_.@-]+\.service$`)

// ReadEnrollment reads the one enrollment in dir. None, more than one, or a
// file that is not exactly {"unit": "<name>.service"} named <unit>.json is
// an error: the socket is not created without exactly one enrolled unit.
func ReadEnrollment(dir string) (Enrollment, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return Enrollment{}, err
	}
	switch len(paths) {
	case 0:
		return Enrollment{}, fmt.Errorf("no runner is enrolled in %s", dir)
	case 1:
	default:
		return Enrollment{}, fmt.Errorf("%d runners are enrolled in %s; this release serves exactly one", len(paths), dir)
	}
	b, err := os.ReadFile(paths[0]) // #nosec G304 -- a file in the operator's enrollment directory
	if err != nil {
		return Enrollment{}, err
	}
	var e Enrollment
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return Enrollment{}, fmt.Errorf("%s: %w", paths[0], err)
	}
	// More() reports false at a "]" or "}", so `{...}]` would pass it: only
	// EOF after the one object is the end.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Enrollment{}, fmt.Errorf("%s: trailing data", paths[0])
	}
	if !unitName.MatchString(e.Unit) || filepath.Base(paths[0]) != e.Unit+".json" {
		return Enrollment{}, errors.New(paths[0] + ": want {\"unit\":\"<name>.service\"} in <name>.service.json")
	}
	return e, nil
}
