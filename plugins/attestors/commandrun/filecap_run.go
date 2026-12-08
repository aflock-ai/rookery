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

package commandrun

import (
	"errors"
	"fmt"
	"os"

	"github.com/aflock-ai/rookery/attestation/filecap"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// A traced run under file capabilities (docs/design/planned/
// cilock-file-capabilities.md): the tracer's setup runs inside
// filecap.Privileged, stage 1 drops everything but what leaving the build
// mount namespace needs before any path the caller chose is read and before
// the fork, and stage 2 drops the rest once the build has started. Both drop
// the thread runCmd runs and forks on, and lock runCmd to it for good.

func init() {
	ebpf.Privileged = filecap.Privileged
	ebpf.RebuildAllowed = func() bool { return !filecap.Active() }
}

// fileCapNamespaceKeep is what stage 1 keeps when the build has a mount
// namespace of its own: setns back into cilock's needs CAP_SYS_ADMIN and
// CAP_SYS_CHROOT, and chroot(".") needs CAP_SYS_CHROOT (restoreThreadFS).
var fileCapNamespaceKeep = filecap.Mask(filecap.CapSysAdmin, filecap.CapSysChroot)

// fileCapEnvCheck refuses a refused knob before the tracer loads. The CLI
// refuses them at process start too; this catches what a flag set after it
// (--diagnose sets CILOCK_DIAGNOSE).
func fileCapEnvCheck() error {
	if !filecap.Active() {
		return nil
	}
	if !filecap.Parked() {
		return errors.New("this cilock runs from file capabilities but did not clear them at process start " +
			"(cli.EnforceFileCaps), so it will not trace with them")
	}
	return FileCapEnvError(os.LookupEnv)
}

// fileCapDrop is filecap.DropAllBut with the run's wording.
func fileCapDrop(keep uint64) error {
	if err := filecap.DropAllBut(keep); err != nil {
		return fmt.Errorf("dropping cilock's file capabilities before the build: %w", err)
	}
	return nil
}

// fileCapPrivilege is _meta.host.tracer.privilege, nil when cilock did not
// run from file capabilities.
func fileCapPrivilege() *V02HostTracerPrivilege {
	r := filecap.Snapshot()
	if r == nil {
		return nil
	}
	forkThreadDropped := r.ForkThreadDropped
	return &V02HostTracerPrivilege{
		Source:            r.Source,
		Permitted:         capNameList(r.Permitted),
		KeptPastSetup:     capNameList(r.KeptPastSetup),
		Threads:           r.Threads,
		Retained:          capNameList(r.Retained),
		ForkThreadDropped: &forkThreadDropped,
		Dropped:           r.Dropped,
	}
}

func capNameList(mask uint64) *[]string {
	out := capMaskNames(mask)
	return &out
}
