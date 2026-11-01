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

//go:build linux

package nodelaunch

import (
	"errors"
	"fmt"

	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
)

// box checks the unit is idle and runs the published template plus this
// user's drop-in for this workspace, and hashes those same bytes into the
// launch's profile.
func (s *Server) box(st UnitState, req Request, l *Launch) error {
	// The files on disk are not what systemd would run until a daemon-reload, so hashing them
	// would describe a boundary the agent does not get. Refuse before reading any of them.
	if st.NeedReload {
		return fmt.Errorf("unit for %s has changed on disk since systemd loaded it; run systemctl daemon-reload", req.User)
	}
	if st.ActiveState != stateInactive && st.ActiveState != "failed" {
		return fmt.Errorf("unit for %s is %s, not inactive", req.User, st.ActiveState)
	}
	template, err := s.ReadFile(st.Fragment)
	if err != nil {
		return fmt.Errorf("reading %s: %w", st.Fragment, err)
	}
	files := make([]nodeunit.DropInFile, 0, len(st.DropIns))
	for _, p := range st.DropIns {
		b, rerr := s.ReadFile(p)
		if rerr != nil {
			return fmt.Errorf("reading %s: %w", p, rerr)
		}
		files = append(files, nodeunit.DropInFile{Path: p, Content: b})
	}
	spec, err := nodeunit.CheckUnitFiles(req.User, st.Fragment, template, files)
	if err != nil {
		return err
	}
	if req.Workspace != "" && spec.Workspace != req.Workspace { // empty means the drop-in's
		return fmt.Errorf("workspace %s is not the one enabled for %s", req.Workspace, req.User)
	}
	l.Profile, err = nodeunit.NewProfile(req.User, template, files)
	return err
}

// started refuses a started unit the receipt cannot be read back from.
func started(st UnitState) error {
	if st.MainPID == 0 || st.ControlGroup == "" || st.InvocationID == "" {
		return errors.New("started unit reports no main pid, cgroup or invocation")
	}
	return nil
}
