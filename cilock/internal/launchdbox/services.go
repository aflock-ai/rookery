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

package launchdbox

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Service is one row of the system domain's services section: the job's pid
// (0 when it is not running) and its label.
type Service struct {
	PID   int
	Label string
}

// ParseServices reads the services section of `launchctl print system`, which
// a non-root caller can make (measured on macOS 27.2). Each row is two tabs,
// the pid, the last exit status, a tab and the label. Only the one
// "\tservices = {" section counts; a second one, an unclosed one, a row it
// cannot read or a label seen twice refuses: the node sweeps by this list, so
// a reading it cannot stand behind is never an empty one.
func ParseServices(out []byte) ([]Service, error) {
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	if len(lines) < 2 || lines[0] != "system = {" || lines[len(lines)-1] != "}" {
		return nil, errors.New("launchctl print: not the output for the system domain")
	}
	var got []Service
	seen := map[string]bool{}
	sections, open := 0, false
	for _, l := range lines[1 : len(lines)-1] {
		switch {
		case l == "\tservices = {":
			if open || sections > 0 {
				return nil, errors.New("launchctl print: more than one services section")
			}
			sections, open = 1, true
		case open && l == "\t}":
			open = false
		case open:
			s, err := serviceRow(l)
			if err != nil {
				return nil, err
			}
			if seen[s.Label] {
				return nil, fmt.Errorf("launchctl print: service %s listed twice", s.Label)
			}
			seen[s.Label] = true
			got = append(got, s)
		}
	}
	if open || sections != 1 {
		return nil, errors.New("launchctl print: no closed services section")
	}
	return got, nil
}

func serviceRow(l string) (Service, error) {
	i := strings.LastIndexByte(l, '\t')
	if !strings.HasPrefix(l, "\t\t") || i < 2 {
		return Service{}, fmt.Errorf("launchctl print: service row %q", l)
	}
	label, cols := l[i+1:], strings.Fields(l[2:i])
	if label == "" || strings.ContainsAny(label, " \t") || len(cols) != 2 {
		return Service{}, fmt.Errorf("launchctl print: service row %q", l)
	}
	pid, err := strconv.Atoi(cols[0])
	if err != nil || pid < 0 || cols[0] != strconv.Itoa(pid) {
		return Service{}, fmt.Errorf("launchctl print: service pid %q", cols[0])
	}
	return Service{PID: pid, Label: label}, nil
}
