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

package nodeunit

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
)

// ParseDropIn accepts exactly the bytes RenderDropIn writes for some valid
// spec: it reads User= and WorkingDirectory=, re-renders, and requires a
// byte-for-byte match. Any other directive, ordering or whitespace is refused.
func ParseDropIn(content []byte) (AgentSpec, error) {
	rest, ok := bytes.CutPrefix(content, []byte(dropInHead))
	if !ok {
		return AgentSpec{}, errors.New("drop-in: not written by cilock node enable-agent")
	}
	lines := strings.SplitN(string(rest), "\n", 3)
	if len(lines) < 2 {
		return AgentSpec{}, errors.New("drop-in: truncated")
	}
	user, okU := strings.CutPrefix(lines[0], "User=")
	ws, okW := strings.CutPrefix(lines[1], "WorkingDirectory=")
	if !okU || !okW {
		return AgentSpec{}, errors.New("drop-in: want User= then WorkingDirectory=")
	}
	spec := AgentSpec{User: user, Workspace: ws}
	want, err := RenderDropIn(spec)
	if err != nil {
		return AgentSpec{}, fmt.Errorf("drop-in: %w", err)
	}
	if want != string(content) {
		return AgentSpec{}, errors.New("drop-in: differs from the rendered form")
	}
	return spec, nil
}

// CheckUnitFiles is the node's pre-launch gate over the files the manager
// reports for cilock-agent@<user>.service and the bytes the caller read from
// them once: the fragment is the published template at TemplatePath, and
// there is exactly one drop-in, at DropInPath(user), that parses and names
// user. A top-level service.d drop-in, an edited template or a second file is
// refused, so a receipt's profile can only describe the boundary this package
// defines.
func CheckUnitFiles(user, fragmentPath string, template []byte, dropins []DropInFile) (AgentSpec, error) {
	want, err := DropInPath(user)
	if err != nil {
		return AgentSpec{}, err
	}
	if fragmentPath != TemplatePath {
		return AgentSpec{}, fmt.Errorf("unit fragment is %q, want %q", fragmentPath, TemplatePath)
	}
	if !IsPublishedTemplate(sha256Hex(template)) {
		return AgentSpec{}, errors.New("unit template is not a published cilock-agent@.service")
	}
	if len(dropins) != 1 || dropins[0].Path != want {
		return AgentSpec{}, fmt.Errorf("unit has %d drop-ins, want exactly %s", len(dropins), want)
	}
	spec, err := ParseDropIn(dropins[0].Content)
	if err != nil {
		return AgentSpec{}, err
	}
	if spec.User != user {
		return AgentSpec{}, fmt.Errorf("drop-in names user %q, launch is for %q", spec.User, user)
	}
	return spec, nil
}
