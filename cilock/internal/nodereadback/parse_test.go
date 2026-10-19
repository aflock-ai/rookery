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
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The testdata files are captured from cilock-agent@.service on the NitroTPM
// host (Ubuntu 24.04, systemd 255.4, kernel 7.0), read as an unprivileged
// system user of another uid: the access the node itself has.
func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	require.NoError(t, err)
	return b
}

func TestParseStatusReadsTheBoxCapture(t *testing.T) {
	st, err := ParseStatus(fixture(t, "agent.status"))
	require.NoError(t, err)
	require.Equal(t, [4]uint64{1001, 1001, 1001, 1001}, st.UID)
	require.Equal(t, uint64(1), st.NoNewPrivs)
	require.Equal(t, uint64(2), st.Seccomp)
	require.Equal(t, map[string]uint64{"CapInh": 0, "CapPrm": 0, "CapEff": 0, "CapBnd": 0, "CapAmb": 0}, st.Caps)
}

func TestParseStatusRefusesAnythingButOneWellFormedLineEach(t *testing.T) {
	good := string(fixture(t, "agent.status"))
	for name, bad := range map[string]string{
		"no NoNewPrivs":   strings.Replace(good, "NoNewPrivs:\t1\n", "", 1),
		"no CapAmb":       strings.Replace(good, "CapAmb:\t0000000000000000\n", "", 1),
		"CapBnd twice":    good + "CapBnd:\t0000000000000000\n",
		"short cap":       strings.Replace(good, "CapEff:\t0000000000000000", "CapEff:\t0", 1),
		"non-hex cap":     strings.Replace(good, "CapEff:\t0000000000000000", "CapEff:\t000000000000000g", 1),
		"three uids":      strings.Replace(good, "Uid:\t1001\t1001\t1001\t1001", "Uid:\t1001\t1001\t1001", 1),
		"negative uid":    strings.Replace(good, "Uid:\t1001", "Uid:\t-1", 1),
		"word NoNewPrivs": strings.Replace(good, "NoNewPrivs:\t1", "NoNewPrivs:\tyes", 1),
		"empty":           "",
	} {
		_, err := ParseStatus([]byte(bad))
		require.Error(t, err, name)
	}
}

func TestParseCgroupAcceptsOnlyOneV2Line(t *testing.T) {
	got, err := ParseCgroup(fixture(t, "agent.cgroup"))
	require.NoError(t, err)
	require.Equal(t, `/system.slice/system-a2cprobe\x2dagent.slice/a2cprobe-agent@a2cprobe1.service`, got)
	for name, bad := range map[string]string{
		"v1 line":    "12:pids:/system.slice/x.service\n",
		"hybrid":     "0::/system.slice/x.service\n1:name=systemd:/x\n",
		"relative":   "0::system.slice\n",
		"empty":      "",
		"blank line": "\n",
	} {
		_, err := ParseCgroup([]byte(bad))
		require.Error(t, err, name)
	}
}

func TestParseMountinfoReadsTheBoxCaptureAndUnescapes(t *testing.T) {
	mounts, err := ParseMountinfo(fixture(t, "agent.mountinfo"))
	require.NoError(t, err)
	require.Len(t, mounts, 48)
	byPoint := map[string]Mount{}
	for _, m := range mounts {
		byPoint[m.Point] = m
	}
	require.Equal(t, Mount{ID: 316, Parent: 313, Dev: "0:29", Root: "/systemd/inaccessible/dir", Point: "/home", FSType: "tmpfs", Source: "tmpfs"}, byPoint["/home"])
	require.Equal(t, "/systemd/inaccessible/dir", byPoint["/var/lib/cilock-node"].Root)
	require.Equal(t, Mount{ID: 332, Parent: 313, Dev: "0:51", Root: "/", Point: "/run", FSType: "tmpfs", Source: "tmpfs"}, byPoint["/run"])
	// \134 is the kernel's escape for a backslash in a path.
	pressure := `/sys/fs/cgroup/system.slice/system-a2cprobe\x2dagent.slice/a2cprobe-agent@a2cprobe1.service/memory.pressure`
	require.Contains(t, byPoint, pressure)

	host, err := ParseMountinfo(fixture(t, "host.mountinfo"))
	require.NoError(t, err)
	require.Len(t, host, 26)
}

func TestParseMountinfoRefusesAMalformedLine(t *testing.T) {
	good := "35 28 0:29 / /run rw,nosuid,nodev shared:12 - tmpfs tmpfs rw\n"
	_, err := ParseMountinfo([]byte(good))
	require.NoError(t, err)
	// An nsfs bind mount's root is not a path; a worker's real mountinfo has one.
	nsfs, err := ParseMountinfo([]byte("540 30 0:4 net:[4026532609] /run/netns/x rw shared:1 - nsfs nsfs rw\n"))
	require.NoError(t, err)
	require.Equal(t, "net:[4026532609]", nsfs[0].Root)
	for name, bad := range map[string]string{
		"no separator":    "35 28 0:29 / /run rw,nosuid,nodev shared:12 tmpfs tmpfs rw\n",
		"no source":       "35 28 0:29 / /run rw - tmpfs\n",
		"bad id":          strings.Replace(good, "35 ", "x ", 1),
		"short escape":    strings.Replace(good, " /run ", ` /run\04 `, 1),
		"non-octal":       strings.Replace(good, " /run ", ` /run\09x `, 1),
		"escape over 255": strings.Replace(good, " /run ", ` /run\777 `, 1),
		"one bad of two":  good + "garbage\n",
		"no super opts":   "35 28 0:29 / /run rw,nosuid,nodev shared:12 - tmpfs tmpfs\n",
		"extra field":     strings.Replace(good, " rw\n", " rw x\n", 1),
		"double space":    strings.Replace(good, " / /run", "  / /run", 1),
		"bad dev":         strings.Replace(good, "0:29", "0x29", 1),
		"relative point":  strings.Replace(good, " /run ", " run ", 1),
		"repeated id":     good + strings.Replace(good, " /run ", " /mnt ", 1),
		"empty":           "",
	} {
		_, err := ParseMountinfo([]byte(bad))
		require.Error(t, err, name)
	}
}

// A root is a clean absolute path on every filesystem; the only exception is
// an nsfs root naming a namespace.
func TestParseMountinfoRefusesARootThatIsNotACleanPath(t *testing.T) {
	line := func(root, fstype string) string {
		return "35 28 0:29 " + root + " /run rw shared:12 - " + fstype + " " + fstype + " rw\n"
	}
	for _, fstype := range []string{"ext4", "tmpfs", "nsfs"} {
		for _, root := range []string{
			"..", "/..", "/a/../b", "/systemd/inaccessible/../dbus", "/./a", ".",
			"//", "/a//b", "/systemd/inaccessible/dir//deleted",
			"/a/", "/systemd/inaccessible/",
			"a", "systemd/inaccessible/dir",
		} {
			_, err := ParseMountinfo([]byte(line(root, fstype)))
			require.Error(t, err, "%s root %q", fstype, root)
		}
		_, err := ParseMountinfo([]byte(line("/systemd/inaccessible/dir", fstype)))
		require.NoError(t, err, fstype)
	}
	for _, root := range []string{"net:[4026532609]", "mnt:[4026531841]", "pid_for_children:[1]"} {
		_, err := ParseMountinfo([]byte(line(root, "nsfs")))
		require.NoError(t, err, root)
		_, err = ParseMountinfo([]byte(line(root, "ext4")))
		require.Error(t, err, "ext4 root %q", root)
	}
	for _, root := range []string{"net:[]", "net:[12a]", ":[1]", "Net:[1]", "net:[1]x", "net:[1]/"} {
		_, err := ParseMountinfo([]byte(line(root, "nsfs")))
		require.Error(t, err, "nsfs root %q", root)
	}
}

func TestParseNetDevListsInterfaces(t *testing.T) {
	agent, err := ParseNetDev(fixture(t, "agent.netdev"))
	require.NoError(t, err)
	require.Equal(t, []string{"lo"}, agent)
	host, err := ParseNetDev(fixture(t, "host.netdev"))
	require.NoError(t, err)
	require.Equal(t, []string{"enp39s0", "lo"}, host)
	for name, bad := range map[string]string{
		"no header":        "lo: 0 0\n",
		"no colon":         "Inter-|\n face |\nlo 0 0\n",
		"empty name":       "Inter-|\n face |\n   : 0 0\n",
		"header only1":     "Inter-|\n",
		"no second header": strings.Replace(string(fixture(t, "host.netdev")), " face |", "", 1),
		"row, no counters": "Inter-|\n face |\n    lo:\n",
		"15 counters":      strings.Replace(string(fixture(t, "agent.netdev")), "       0          0\n", "       0\n", 1),
		"17 counters":      strings.Replace(string(fixture(t, "agent.netdev")), "          0\n", "          0 0\n", 1),
		"non-number":       strings.Replace(string(fixture(t, "agent.netdev")), "    0     0", "    x     0", 1),
		"negative counter": strings.Replace(string(fixture(t, "agent.netdev")), "    0     0", "   -1     0", 1),
	} {
		_, err := ParseNetDev([]byte(bad))
		require.Error(t, err, name)
	}
}
