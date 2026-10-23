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

// jade:ring local

package nodeinstall

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
	"github.com/stretchr/testify/require"
)

func usermods(calls []string) []string {
	var out []string
	for _, c := range calls {
		if strings.HasPrefix(c, "usermod") {
			out = append(out, c)
		}
	}
	return out
}

// #15156: enroll, status and serve run as the node account and open the TPM,
// so install puts that account in the group the device itself names. The
// group is read from the device: "tpm" here, never an assumed "tss".
func TestInstallJoinsTheNodeToTheGroupTheTPMDeviceNames(t *testing.T) {
	for _, group := range []string{"tss", "tpm"} {
		f := newFake(t)
		f.tpm.Group = group
		require.NoError(t, Install(f.Host))
		require.Equal(t, []string{"usermod --append --groups " + group + " " + nodeunit.NodeUser}, usermods(f.calls))
		require.Equal(t, "pass", status(Doctor(f.Host), "tpm-access"))
	}
}

// A rerun on a node already in the group changes nothing.
func TestInstallLeavesAnExistingTPMGrantAlone(t *testing.T) {
	f := newFake(t)
	require.NoError(t, Install(f.Host))
	f.calls = nil
	require.NoError(t, Install(f.Host))
	require.Empty(t, usermods(f.calls))
}

// No /dev/tpmrm0 is verified absence: nothing to grant, and the doctor's tpm
// check already says the node is ALPS 1 only.
func TestInstallGrantsNothingWithoutATPM(t *testing.T) {
	f := newFake(t)
	f.tpm = nil
	require.NoError(t, Install(f.Host))
	require.Empty(t, usermods(f.calls))
	require.Equal(t, "skip", status(Doctor(f.Host), "tpm-access"))
}

// A device install cannot read is not "no TPM": install stops before the
// polkit rule, so a node that cannot open its TPM is never left half-made.
func TestInstallRefusesATPMDeviceItCannotRead(t *testing.T) {
	f := newFake(t)
	f.tpmErr = errors.New("permission denied")
	require.ErrorContains(t, Install(f.Host), "permission denied")
	require.Empty(t, usermods(f.calls))
	_, err := os.Stat(f.Root + PolkitRulePath)
	require.True(t, os.IsNotExist(err), "the polkit rule was written for a node that cannot open its TPM")
	require.Equal(t, "fail", status(Doctor(f.Host), "tpm-access"))
}

// Every way the device could be opened only by joining a group that is not a
// TPM group is refused: root's group, a group with no read and write, a
// privileged group, and something that is not a character device.
func TestInstallRefusesADeviceNoTPMGroupCanOpen(t *testing.T) {
	for name, d := range map[string]Device{
		"root group":    {Char: true, GID: 0, Group: "root", Perm: 0o660},
		"group no rw":   {Char: true, GID: 113, Group: "tss", Perm: 0o600},
		"group ro":      {Char: true, GID: 113, Group: "tss", Perm: 0o640},
		"disk group":    {Char: true, GID: 6, Group: "disk", Perm: 0o660},
		"regular file":  {Char: false, GID: 113, Group: "tss", Perm: 0o660},
		"unnamed group": {Char: true, GID: 4242, Group: "", Perm: 0o660},
	} {
		f := newFake(t)
		f.tpm = &d
		err := Install(f.Host)
		require.Error(t, err, name)
		require.ErrorContains(t, err, TPMDevice, name)
		require.Empty(t, usermods(f.calls), name)
	}
}

// The doctor fails a node account that cannot open the device, and one that
// does not exist, and passes one the device's owner is.
func TestDoctorChecksTheNodeCanOpenTheTPM(t *testing.T) {
	f := newFake(t)
	require.Equal(t, "fail", status(Doctor(f.Host), "tpm-access"), "no node account")
	require.NoError(t, Install(f.Host))
	f.groups[nodeunit.NodeUser] = nil
	require.Equal(t, "fail", status(Doctor(f.Host), "tpm-access"), "node not in the group")
	f.tpm.UID, _ = strconv.Atoi(f.users[nodeunit.NodeUser].Uid)
	f.tpm.Perm = 0o600
	require.Equal(t, "pass", status(Doctor(f.Host), "tpm-access"), "node owns the device")
}

// The kernel reads the owner bits alone when the uid owns the device, so a
// node that owns /dev/tpmrm0 with mode 0460 cannot write it whatever group it
// is in (#15251 review). Install refuses that device and joins no group;
// doctor fails it. An owner with read and write needs no group.
func TestTPMAccessIsTheKernelsOwnerThenGroupThenOther(t *testing.T) {
	f := newFake(t)
	require.NoError(t, Install(f.Host))
	uid, err := strconv.Atoi(f.users[nodeunit.NodeUser].Uid)
	require.NoError(t, err)

	f.calls = nil
	f.tpm = &Device{Char: true, UID: uid, GID: 113, Group: "tss", Perm: 0o460}
	f.groups[nodeunit.NodeUser] = nil
	require.ErrorContains(t, Install(f.Host), "0460")
	require.Empty(t, usermods(f.calls), "a group cannot give the owner the write its own bits deny")
	f.groups[nodeunit.NodeUser] = []string{"tss"}
	require.Equal(t, "fail", status(Doctor(f.Host), "tpm-access"), "owner bits decide, not the group's")

	f.calls = nil
	f.groups[nodeunit.NodeUser] = nil
	f.tpm.Perm = 0o600
	require.NoError(t, Install(f.Host))
	require.Empty(t, usermods(f.calls), "the owner needs no group")
	require.Equal(t, "pass", status(Doctor(f.Host), "tpm-access"))

	// Not the owner, not in the group: only the other bits remain.
	f.tpm = &Device{Char: true, UID: 0, GID: 113, Group: "tss", Perm: 0o666}
	require.Equal(t, "pass", status(Doctor(f.Host), "tpm-access"))
	f.tpm.Perm = 0o660
	require.Equal(t, "fail", status(Doctor(f.Host), "tpm-access"))
}
