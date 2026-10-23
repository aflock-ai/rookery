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

package nodeinstall

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"slices"
	"strconv"
	"syscall"

	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
)

// TPMDevice is the kernel resource manager every node command opens as the
// node account: enroll, status and serve.
const TPMDevice = "/dev/tpmrm0"

// Device is what stat says about a device node: whether it is a character
// device, its owner and group, the group's name, and its permission bits.
type Device struct {
	Char     bool
	UID, GID int
	Group    string
	Perm     os.FileMode
}

func defaultDeviceOf(p string) (Device, error) {
	fi, err := os.Stat(p)
	if err != nil {
		return Device{}, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return Device{}, errors.New("no owner in stat")
	}
	d := Device{Char: fi.Mode()&os.ModeCharDevice != 0, UID: int(st.Uid), GID: int(st.Gid), Perm: fi.Mode().Perm()}
	if g, err := user.LookupGroupId(strconv.Itoa(d.GID)); err == nil {
		d.Group = g.Name
	}
	return d, nil
}

// tpmDevice is /dev/tpmrm0 as stat sees it, or nil when there is none: absent
// is verified, so there is nothing to grant. A stat that fails any other way,
// or something that is not a character device, is an error: not "no TPM".
func (h Host) tpmDevice() (*Device, error) {
	d, err := h.DeviceOf(h.path(TPMDevice))
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("reading %s: %w", TPMDevice, err)
	case !d.Char:
		return nil, fmt.Errorf("%s is not a character device", TPMDevice)
	}
	return &d, nil
}

// opensRW is the kernel's DAC decision for read and write by uid: the owner
// bits alone when uid owns the device, else the group bits when the account is
// in the device's group, else the other bits. A class that matches decides,
// even when a later class would allow more.
func opensRW(d Device, uid string, groups []string) bool {
	switch {
	case strconv.Itoa(d.UID) == uid:
		return d.Perm&0o600 == 0o600
	case slices.Contains(groups, d.Group):
		return d.Perm&0o060 == 0o060
	}
	return d.Perm&0o006 == 0o006
}

// nodeAccount is the node account and its groups.
func (h Host) nodeAccount() (*user.User, []string, error) {
	u, err := h.LookupUser(nodeunit.NodeUser)
	if err != nil {
		return nil, nil, fmt.Errorf("looking up %s: %w", nodeunit.NodeUser, err)
	}
	groups, err := h.UserGroups(u)
	if err != nil {
		return nil, nil, fmt.Errorf("reading %s's groups: %w", nodeunit.NodeUser, err)
	}
	return u, groups, nil
}

// grantTPM lets the node account open the TPM, once. An account that owns
// the device is decided by the owner bits alone, which no group can widen. Any
// other account joins the group the device itself names, never an assumed
// "tss", and only a group that may read and write it and reaches nothing past
// the TPM: not root's, not one with no name, not a privileged one.
func (h Host) grantTPM() error {
	d, err := h.tpmDevice()
	if err != nil || d == nil {
		return err
	}
	u, groups, err := h.nodeAccount()
	if err != nil {
		return err
	}
	if strconv.Itoa(d.UID) == u.Uid {
		if !opensRW(*d, u.Uid, groups) {
			return fmt.Errorf("%s owns %s, but its mode %04o does not let its owner read and write it, and no group can; "+
				"give the device back to root and a tss group (0660), then run cilock node install again", nodeunit.NodeUser, TPMDevice, d.Perm)
		}
		return nil
	}
	if d.GID == 0 || d.Perm&0o060 != 0o060 || d.Group == "" || (privilegedGroups[d.Group] && d.Group != "tss") {
		return fmt.Errorf("%s is group %q (gid %d) mode %04o: no TPM group may read and write it, and the node account joins no other. "+
			"Install your distribution's TPM udev rules (tpm-udev on Debian and Ubuntu, tpm2-tss elsewhere), check the device is 0660 to a tss group, then run cilock node install again",
			TPMDevice, d.Group, d.GID, d.Perm)
	}
	if slices.Contains(groups, d.Group) {
		return nil
	}
	return h.run("usermod", "--append", "--groups", d.Group, nodeunit.NodeUser)
}

// tpmAccessCheck says whether the node account can open the TPM, by the same
// decision the kernel makes on the device's mode bits.
func tpmAccessCheck(h Host) Check {
	const name = "tpm-access"
	d, err := h.tpmDevice()
	switch {
	case err != nil:
		return Check{name, statusFail, err.Error()}
	case d == nil:
		return Check{name, statusSkip, "no " + TPMDevice}
	}
	u, groups, err := h.nodeAccount()
	if err != nil {
		return Check{name, statusFail, err.Error() + "; run cilock node install"}
	}
	if !opensRW(*d, u.Uid, groups) {
		return Check{name, statusFail, fmt.Sprintf("%s cannot read and write %s (owner uid %d, group %q, mode %04o); run cilock node install",
			nodeunit.NodeUser, TPMDevice, d.UID, d.Group, d.Perm)}
	}
	return Check{name, statusPass, fmt.Sprintf("%s reads and writes %s (owner uid %d, group %q, mode %04o)", nodeunit.NodeUser, TPMDevice, d.UID, d.Group, d.Perm)}
}
