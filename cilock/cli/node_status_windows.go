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
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os/user"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/nodestatus"
	"github.com/aflock-ai/rookery/cilock/internal/nodetpm"
)

// On Windows a node enrolls a TPM key through TBS and has no launch boundary
// (alps2-contract.md A17), so status reads the TPM, the EK an approver
// compares, the node key and the registration, and nothing a Linux launcher
// installs. The platform is not asked: its remedies name cilock node setup,
// which Windows does not have, so --platform-url and --offline change nothing
// here (docs/design/planned/windows-tpm-node-key.md).
type nodeStatusOptions struct {
	device, stateDir, platformURL, ekType string
	offline                               bool
}

const windowsCompare = `
compare this EK with the one the approval page shows before you approve it
`

func runNodeStatus(_ context.Context, w io.Writer, o nodeStatusOptions) error {
	facts := windowsStatusFacts(o.device, o.stateDir, func(device string) (nodestatus.TPM, func(), error) {
		t, err := nodetpm.OpenDevice(device)
		if err != nil {
			return nil, nil, err
		}
		return nodestatus.DeviceTPM{T: t, EKType: o.ekType}, func() { _ = t.Close() }, nil
	})
	return writeWindowsNodeStatus(w, facts, time.Now(), windowsReader())
}

// windowsStatusFacts reads the four TPM facts. A host TBS reports no TPM 2.0
// on (nodetpm.ErrNoTPM) is the absent TPM, as a missing /dev/tpmrm0 is on
// Linux; any other open failure (access denied, I/O) stays unknown, so a TPM
// that is there and unusable is never reported as absent.
func windowsStatusFacts(device, stateDir string, open func(string) (nodestatus.TPM, func(), error)) []nodestatus.Fact {
	tpm, closeTPM, err := open(device)
	switch {
	case err == nil:
		defer closeTPM()
	case errors.Is(err, nodetpm.ErrNoTPM):
		err = fmt.Errorf("%w: %w", fs.ErrNotExist, err)
	}
	return nodestatus.TPMFacts(device, tpm, err, stateDir)
}

func writeWindowsNodeStatus(w io.Writer, facts []nodestatus.Fact, at time.Time, reader string) error {
	if err := nodestatus.WriteHumanAs(w, facts, at, reader, nodestatus.EnrollVerdict(facts)); err != nil {
		return err
	}
	for _, f := range facts {
		if f.ID == nodestatus.IDEK && f.State == nodestatus.StateRead {
			_, err := fmt.Fprint(w, windowsCompare)
			return err
		}
	}
	return nil
}

// windowsReader names the account status read as: its name and SID.
func windowsReader() string {
	u, err := user.Current()
	if err != nil {
		return "an account Windows did not name (" + err.Error() + ")"
	}
	return u.Username + " (" + u.Uid + ")"
}
