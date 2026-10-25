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

//go:build darwin

package nodelaunch

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
)

// box checks the agent's box job is idle and that the installed plist is the
// published template rendered for this agent and this node, byte for byte,
// then names the published box (macos-es-observer.md section 13.2, 5d-3b).
// The plist is compared whole: the receipt carries the template's digest,
// so any byte the template does not render is a box the receipt would
// misdescribe. The node owns the start socket, so it renders with its own
// euid, the owner ReadStartSocket reads back.
//
// What launchd loaded is not re-read. The plist is root's, in
// /Library/LaunchDaemons, and only root can load another job under the
// label; root is inside the box's trust base, as systemd is on Linux.
func (s *Server) box(st UnitState, req Request, l *Launch) error {
	if st.ActiveState != stateInactive {
		return fmt.Errorf("box for %s is %s, not inactive", req.User, st.ActiveState)
	}
	if req.Workspace != "" {
		return fmt.Errorf("a Mac box has no workspace; the request for %s names %s", req.User, req.Workspace)
	}
	path, err := nodeunit.BoxPlistPath(req.User)
	if err != nil {
		return err
	}
	got, err := s.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}
	want, err := nodeunit.RenderBoxPlist(req.User, os.Geteuid())
	if err != nil {
		return err
	}
	if !bytes.Equal(got, []byte(want)) {
		return fmt.Errorf("%s is not the published box template rendered for %s and this node", path, req.User)
	}
	l.Box, err = nodeunit.BoxProfile(req.User)
	return err
}

// started refuses a started box the receipt cannot be read back from. A
// box job has no cgroup; its invocation is (label, runs).
func started(st UnitState) error {
	if st.MainPID == 0 || st.InvocationID == "" {
		return errors.New("started box reports no pid or invocation")
	}
	return nil
}
