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

// Package launchdbox is the node's side of a macOS box: starting it by its
// start socket, reading its job back from launchd, and reading the start
// socket's owner and mode (docs/design/planned/macos-es-observer.md section 13,
// PR 5d). The parser has no build tag, so it is tested on every host.
package launchdbox

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Job is a system job as `launchctl print system/<label>` reports it. PID is
// 0 exactly when State is not "running". Runs counts the job's starts, so a
// (PID, Runs) pair read before and after names one invocation.
type Job struct {
	State    string
	PID      int
	Runs     int
	Username string
}

// The job keys ParsePrint reads, and the one state that has a pid.
const (
	keyState    = "state"
	keyPID      = "pid"
	keyRuns     = "runs"
	keyUsername = "username"
	stateRun    = "running"
)

// ParsePrint reads `launchctl print system/<label>` output. Only the job's own
// lines count: one tab, "key = value", outside any nested "{ }" section (the
// coalitions nested below carry their own "state"). Any key it reads appearing
// twice, a header naming another job or domain, a missing closing brace, a
// running job without a positive pid or a stopped one with a pid, refuses:
// a reading it cannot stand behind is never a pid.
func ParsePrint(out []byte, label string) (Job, error) {
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	if len(lines) < 2 || lines[0] != "system/"+label+" = {" || lines[len(lines)-1] != "}" {
		return Job{}, fmt.Errorf("launchctl print: not the output for system/%s", label)
	}
	seen, err := topLevel(lines[1 : len(lines)-1])
	if err != nil {
		return Job{}, err
	}
	return jobOf(seen)
}

// topLevel returns the job keys ParsePrint reads from the job's own lines:
// one tab deep, outside every nested section, each at most once.
func topLevel(lines []string) (map[string]string, error) {
	seen := map[string]string{}
	depth := 0
	for _, line := range lines {
		trimmed := strings.TrimLeft(line, "\t")
		if strings.HasSuffix(trimmed, "{") {
			depth++
			continue
		}
		if trimmed == "}" {
			if depth == 0 {
				return nil, errors.New("launchctl print: a closing brace before the end")
			}
			depth--
			continue
		}
		key, value, ok := strings.Cut(trimmed, " = ")
		if depth != 0 || len(line)-len(trimmed) != 1 || !ok {
			continue
		}
		switch key {
		case keyState, keyPID, keyRuns, keyUsername:
			if _, dup := seen[key]; dup {
				return nil, fmt.Errorf("launchctl print: %s appears twice", key)
			}
			seen[key] = value
		}
	}
	if depth != 0 {
		return nil, errors.New("launchctl print: an unclosed section")
	}
	return seen, nil
}

// jobOf judges the keys topLevel read: state, runs and username present, and
// a pid exactly when the job is running, positive.
func jobOf(seen map[string]string) (Job, error) {
	for _, k := range []string{keyState, keyRuns, keyUsername} {
		if _, ok := seen[k]; !ok {
			return Job{}, fmt.Errorf("launchctl print: no %s", k)
		}
	}
	j := Job{State: seen[keyState], Username: seen[keyUsername]}
	runs, err := strconv.Atoi(seen[keyRuns])
	if err != nil || runs < 0 {
		return Job{}, fmt.Errorf("launchctl print: runs %q", seen[keyRuns])
	}
	j.Runs = runs
	pid, hasPID := seen[keyPID]
	switch {
	case j.State == stateRun && !hasPID:
		return Job{}, errors.New("launchctl print: a running job with no pid")
	case j.State != stateRun && hasPID:
		return Job{}, fmt.Errorf("launchctl print: a %s job with pid %s", j.State, pid)
	case hasPID:
		if j.PID, err = strconv.Atoi(pid); err != nil || j.PID <= 0 {
			return Job{}, fmt.Errorf("launchctl print: pid %q", pid)
		}
	}
	return j, nil
}
