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

// jade:ring local

package nodereadback

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/stretchr/testify/require"
)

func row(id, parent int, dev, root, point, fstype string) string {
	return fmt.Sprintf("%d %d %s %s %s rw shared:1 - %s %s rw\n", id, parent, dev, root, point, fstype, fstype)
}

func hexSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func coverIDs(m nodeevidence.MountsV6) []int {
	ids := make([]int, 0, len(m.HostCover))
	for _, h := range m.HostCover {
		ids = append(ids, h.ID)
	}
	return ids
}

func TestMountsOfTheBoxCaptureAreEveryRowVerbatim(t *testing.T) {
	agent, host := fixture(t, "agent.mountinfo"), fixture(t, "host.mountinfo")
	realPaths := []nodeevidence.DeniedReal{
		{Path: "/run/user", Real: "/run/user"},
		{Path: "/var/run/docker.sock", Real: "/run/docker.sock"},
	}
	got := mounts(4242, agent, host, host, nil, nil, realPaths)

	require.Equal(t, Observed, got.Status)
	require.Equal(t, "node:/proc/mountinfo", got.Source)
	require.Equal(t, 4242, got.PID)
	require.Equal(t, hexSum(agent), got.AgentSHA256)
	require.Equal(t, hexSum(host), got.HostSHA256)
	require.Equal(t, realPaths, got.DeniedReal)

	// Every agent line, in table order, with nothing dropped or judged.
	lines := strings.Split(strings.TrimSuffix(string(agent), "\n"), "\n")
	require.Len(t, got.Agent, len(lines))
	for i, l := range lines {
		f := strings.Fields(l)
		require.Equal(t, f[0]+" "+f[1]+" "+f[2], fmt.Sprintf("%d %d %s", got.Agent[i].ID, got.Agent[i].Parent, got.Agent[i].Dev), i)
	}
	require.Contains(t, got.Agent, nodeevidence.AgentMountV6{ID: 316, Parent: 313, Dev: "0:29", Root: "/systemd/inaccessible/dir", Point: "/home", FSType: "tmpfs"})
	require.Contains(t, got.Agent, nodeevidence.AgentMountV6{ID: 332, Parent: 313, Dev: "0:51", Root: "/", Point: "/run", FSType: "tmpfs"})

	// The host root and the host /run cover both paths; /run/lock is beside them.
	require.Equal(t, []nodeevidence.HostMount{
		{ID: 28, Parent: 1, Dev: "259:1", Root: "/", Point: "/", FSType: "ext4"},
		{ID: 35, Parent: 28, Dev: "0:29", Root: "/", Point: "/run", FSType: "tmpfs"},
	}, got.HostCover)
	require.Equal(t, []int{28, 35, 36}, coverIDs(mounts(4242, agent, host, host, nil, nil, []nodeevidence.DeniedReal{{Path: "/run", Real: "/run"}})))
}

func TestHostCoverIsTheWalkToEachRealPathAndEverythingAtOrBelowIt(t *testing.T) {
	host := []byte(row(1, 0, "259:1", "/", "/", "ext4") +
		row(2, 1, "0:29", "/", "/run", "tmpfs") +
		row(3, 2, "0:30", "/", "/run/lock", "tmpfs") +
		row(4, 2, "0:40", "/", "/run", "tmpfs") + // stacked over 2
		row(5, 2, "0:29", "/user", "/run/user", "tmpfs") + // hidden under 4, still at the path
		row(6, 4, "0:41", "/", "/run/user/1000", "tmpfs") +
		row(7, 1, "259:4", "/", "/boot", "ext4") +
		row(8, 4, "0:4", "net:[4026532609]", "/run/user/netns", "nsfs"))
	agent := []byte(row(1, 0, "259:1", "/", "/", "ext4") + row(2, 1, "0:4", "net:[4026532609]", "/run/netns/x", "nsfs"))
	user := nodeevidence.DeniedReal{Path: "/run/user", Real: "/run/user"}

	got := mounts(7, agent, host, host, nil, nil, []nodeevidence.DeniedReal{user})
	require.Equal(t, Observed, got.Status)
	require.Equal(t, []int{1, 2, 4, 5, 6, 8}, coverIDs(got))
	require.Equal(t, nodeevidence.HostMount{ID: 8, Parent: 4, Dev: "0:4", Root: "net:[4026532609]", Point: "/run/user/netns", FSType: "nsfs"}, got.HostCover[5])
	require.Equal(t, "net:[4026532609]", got.Agent[1].Root, "an nsfs row is emitted verbatim")

	// Overlapping paths add nothing twice; "/" covers the whole table.
	again := mounts(7, agent, host, host, nil, nil, []nodeevidence.DeniedReal{user, user, {Path: "/run/user/1000", Real: "/run/user/1000"}})
	require.Equal(t, []int{1, 2, 4, 5, 6, 8}, coverIDs(again))
	require.Equal(t, []int{1, 2, 3, 4, 5, 6, 7, 8}, coverIDs(mounts(7, agent, host, host, nil, nil, []nodeevidence.DeniedReal{{Path: "/", Real: "/"}})))

	// A stack on "/" is climbed too.
	stacked := []byte(row(1, 0, "259:1", "/", "/", "ext4") + row(2, 1, "259:2", "/", "/", "ext4") + row(3, 1, "0:29", "/", "/srv", "tmpfs"))
	require.Equal(t, []int{1, 2}, coverIDs(mounts(7, agent, stacked, stacked, nil, nil, []nodeevidence.DeniedReal{{Path: "/x", Real: "/x"}})))
}

func TestMountsThatCouldNotBeReadAreUnavailableWithNoRows(t *testing.T) {
	agent, host := fixture(t, "agent.mountinfo"), fixture(t, "host.mountinfo")
	realPaths := []nodeevidence.DeniedReal{{Path: "/run/user", Real: "/run/user", Exists: true}}
	for name, got := range map[string]nodeevidence.MountsV6{
		"agent": mounts(4242, nil, host, host, errors.New("ESRCH"), nil, realPaths),
		"host":  mounts(4242, agent, nil, nil, nil, errors.New("EACCES"), realPaths),
	} {
		b, err := json.Marshal(got)
		require.NoError(t, err)
		require.JSONEq(t, `{"status":"unavailable","source":"node:/proc/mountinfo","pid":4242,
			"agent_sha256":"","host_sha256":"","agent":[],"host_cover":[],"denied_real":[],"host_devs":[]}`, string(b), name)
	}
}

func TestMountsThatDoNotParseOrWalkFailWithNoRows(t *testing.T) {
	agent, host := fixture(t, "agent.mountinfo"), fixture(t, "host.mountinfo")
	user := []nodeevidence.DeniedReal{{Path: "/run/user", Real: "/run/user"}}
	twoRoots := string(host) + row(900, 9999, "259:1", "/", "/", "ext4")
	siblings := string(host) + row(901, 28, "0:77", "/", "/run", "tmpfs")
	for name, got := range map[string]nodeevidence.MountsV6{
		"agent garbage":       mounts(9, []byte("garbage\n"), host, host, nil, nil, user),
		"host garbage":        mounts(9, agent, []byte("garbage\n"), []byte("garbage\n"), nil, nil, user),
		"agent empty":         mounts(9, nil, host, host, nil, nil, user),
		"agent unclean root":  mounts(9, []byte(row(1, 0, "259:1", "/a/../b", "/", "ext4")), host, host, nil, nil, user),
		"host two roots":      mounts(9, agent, []byte(twoRoots), []byte(twoRoots), nil, nil, user),
		"host siblings":       mounts(9, agent, []byte(siblings), []byte(siblings), nil, nil, user),
		"real trailing slash": mounts(9, agent, host, host, nil, nil, []nodeevidence.DeniedReal{{Path: "/run/user", Real: "/run/user/"}}),
		"real relative":       mounts(9, agent, host, host, nil, nil, []nodeevidence.DeniedReal{{Path: "/run/user", Real: "run/user"}}),
		"real dotdot":         mounts(9, agent, host, host, nil, nil, []nodeevidence.DeniedReal{{Path: "/run/user", Real: "/run/../etc"}}),
	} {
		require.Equal(t, noMounts(9, Failed), got, name)
	}
}

// F1d: host_devs is the sorted union of the host table read before the
// agent's and the one read after, so a host tmpfs unmounted between the
// reads (here 0:30, a /dev/shm present only before) is still the host's; each
// agent row carries its fstype.
func TestMountsListTheHostDevsOfBothReads(t *testing.T) {
	agent := fixture(t, "agent.mountinfo")
	after := []byte(row(1, 0, "259:1", "/", "/", "ext4") + row(2, 1, "0:29", "/", "/run", "tmpfs"))
	before := []byte(string(after) + row(3, 1, "0:30", "/", "/dev/shm", "tmpfs"))
	user := []nodeevidence.DeniedReal{{Path: "/run/user", Real: "/run/user"}}
	for name, got := range map[string]nodeevidence.MountsV6{
		"gone after the agent read": mounts(9, agent, before, after, nil, nil, user),
		"new after the agent read":  mounts(9, agent, after, before, nil, nil, user),
	} {
		require.Equal(t, Observed, got.Status, name)
		require.Equal(t, []string{"0:29", "0:30", "259:1"}, got.HostDevs, name)
	}
	got := mounts(9, agent, after, after, nil, nil, user)
	require.Equal(t, []string{"0:29", "259:1"}, got.HostDevs)
	for _, a := range got.Agent {
		require.NotEmpty(t, a.FSType, "agent row %d", a.ID)
	}
	require.Contains(t, got.Agent, nodeevidence.AgentMountV6{ID: 332, Parent: 313, Dev: "0:51", Root: "/", Point: "/run", FSType: "tmpfs"})

	var many strings.Builder
	many.WriteString(string(after))
	for i := range nodeevidence.MaxHostDevs {
		many.WriteString(row(10+i, 1, fmt.Sprintf("7:%d", i), "/", fmt.Sprintf("/m%d", i), "tmpfs"))
	}
	require.Equal(t, noMounts(9, Failed), mounts(9, agent, []byte(many.String()), after, nil, nil, user), "host devs past the cap")
	require.Equal(t, noMounts(9, Unavailable), mounts(9, agent, after, after, nil, errors.New("EACCES"), user))
}

// A table past the cap is failed whole; it is never truncated to fit.
func TestMountsPastTheCapFailRatherThanTruncate(t *testing.T) {
	table := func(n int, under string) []byte {
		var b strings.Builder
		b.WriteString(row(1, 0, "259:1", "/", "/", "ext4"))
		for i := 2; i <= n; i++ {
			b.WriteString(row(i, 1, "0:29", "/", fmt.Sprintf("%s/m%d", under, i), "tmpfs"))
		}
		return []byte(b.String())
	}
	host := fixture(t, "host.mountinfo")
	limit := nodeevidence.MaxAgentMounts

	atCap := mounts(3, table(limit, "/a"), host, host, nil, nil, nil)
	require.Equal(t, Observed, atCap.Status)
	require.Len(t, atCap.Agent, limit)
	require.Equal(t, noMounts(3, Failed), mounts(3, table(limit+1, "/a"), host, host, nil, nil, nil))

	under := []nodeevidence.DeniedReal{{Path: "/run/user", Real: "/run/user"}}
	agent := fixture(t, "agent.mountinfo")
	require.Len(t, mounts(3, agent, table(limit, "/run/user"), table(limit, "/run/user"), nil, nil, under).HostCover, limit)
	require.Equal(t, noMounts(3, Failed), mounts(3, agent, table(limit+1, "/run/user"), table(limit+1, "/run/user"), nil, nil, under))
}

func TestMountsRefusesAPidThatNamesNoProcess(t *testing.T) {
	for _, pid := range []int{0, -1} {
		_, err := Mounts(pid, nil, nil, nil, nil, nil, nil)
		require.Error(t, err, pid)
	}
	got, err := Mounts(1, nil, nil, nil, errors.New("ESRCH"), nil, nil)
	require.NoError(t, err)
	require.Equal(t, noMounts(1, Unavailable), got)
}
