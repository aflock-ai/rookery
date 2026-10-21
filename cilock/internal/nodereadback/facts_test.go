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
	"errors"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/stretchr/testify/require"
)

const boxCgroup = `/system.slice/system-a2cprobe\x2dagent.slice/a2cprobe-agent@a2cprobe1.service`

// The paths cilock-agent@.service hides: ProtectHome, the TemporaryFileSystem
// over /run, and InaccessiblePaths.
var boxDenied = []DeniedPath{
	{"/home", "session"}, {"/root", "session"}, {"/run/user", "session"},
	{"/var/lib/cilock-node", "key"}, {"/etc/cilock-node", "key"},
}

func boxFiles(t *testing.T) Files {
	return Files{
		Status: fixture(t, "agent.status"), Cgroup: fixture(t, "agent.cgroup"),
		Mountinfo: fixture(t, "agent.mountinfo"), NetDev: fixture(t, "agent.netdev"),
		HostMountinfo: fixture(t, "host.mountinfo"),
		// The inodes measured on mint-x86-2: a PrivateNetwork unit's net/dev
		// and PID 1's.
		NetDevIno: 4026534422, HostNetDevIno: 4026532012,
	}
}

func boxExpect() Expect { return Expect{UID: 1001, ControlGroup: boxCgroup, Denied: boxDenied} }

func status(facts []Fact, name string) Fact {
	for _, f := range facts {
		if f.Fact == name {
			return f
		}
	}
	return Fact{}
}

// The node never judges a denied path, even on the box capture where every
// one is masked: the verifier derives that from Mounts.
func TestReadbackOfTheBoxCaptureIsObservedAndDeniedIsNeverJudged(t *testing.T) {
	facts, denied := Readback(boxFiles(t), boxExpect())
	o := func(fact, value, src string) Fact { return Fact{fact, value, Observed, src} }
	require.Equal(t, []Fact{
		o("no_new_privs", "1", srcStatus), o("cap_bnd", "0", srcStatus), o("cap_eff", "0", srcStatus),
		o("cap_amb", "0", srcStatus), o("cap_prm", "0", srcStatus), o("cap_inh", "0", srcStatus),
		o("uid", "1001", srcStatus), {"seccomp", "2", Configured, srcStatus},
		o("cgroup", boxCgroup, srcCgroup), o("netns_distinct", "true", srcNetDev),
	}, facts)
	require.Len(t, denied, len(boxDenied))
	for i, d := range denied {
		require.Equal(t, Denied{boxDenied[i].Path, boxDenied[i].Kind, Unavailable, srcMountinfo}, d)
	}
}

func TestReadbackFailsEveryFactThatDoesNotHold(t *testing.T) {
	edit := func(b []byte, old, repl string) []byte { return []byte(strings.Replace(string(b), old, repl, 1)) }
	for name, tc := range map[string]struct {
		mutate func(*Files, *Expect)
		fact   string
	}{
		"nnp off":          {func(f *Files, _ *Expect) { f.Status = edit(f.Status, "NoNewPrivs:\t1", "NoNewPrivs:\t0") }, "no_new_privs"},
		"nnp out of range": {func(f *Files, _ *Expect) { f.Status = edit(f.Status, "NoNewPrivs:\t1", "NoNewPrivs:\t3") }, "no_new_privs"},
		"seccomp off":      {func(f *Files, _ *Expect) { f.Status = edit(f.Status, "Seccomp:\t2", "Seccomp:\t0") }, "seccomp"},
		"seccomp strict":   {func(f *Files, _ *Expect) { f.Status = edit(f.Status, "Seccomp:\t2", "Seccomp:\t1") }, "seccomp"},
		"seccomp unknown":  {func(f *Files, _ *Expect) { f.Status = edit(f.Status, "Seccomp:\t2", "Seccomp:\t7") }, "seccomp"},
		"bounding set": {func(f *Files, _ *Expect) {
			f.Status = edit(f.Status, "CapBnd:\t0000000000000000", "CapBnd:\t0000000000000400")
		}, "cap_bnd"},
		"ambient": {func(f *Files, _ *Expect) {
			f.Status = edit(f.Status, "CapAmb:\t0000000000000000", "CapAmb:\t0000000000000001")
		}, "cap_amb"},
		"inheritable": {func(f *Files, _ *Expect) {
			f.Status = edit(f.Status, "CapInh:\t0000000000000000", "CapInh:\t0000000000000001")
		}, "cap_inh"},
		"saved uid 0":  {func(f *Files, _ *Expect) { f.Status = edit(f.Status, "1001\t1001\t1001\t1001", "1001\t1001\t0\t1001") }, "uid"},
		"other agent":  {func(_ *Files, e *Expect) { e.UID = 1002 }, "uid"},
		"other cgroup": {func(f *Files, _ *Expect) { f.Cgroup = []byte("0::/user.slice/x.scope\n") }, "cgroup"},
		"v1 cgroup":    {func(f *Files, _ *Expect) { f.Cgroup = []byte("12:pids:/x\n") }, "cgroup"},
		"host network": {func(f *Files, _ *Expect) { f.NetDev = fixture(t, "host.netdev") }, "netns_distinct"},
		// Same interface sets prove nothing: a host with only lo is refused.
		// G-4 round 1: one namespace sampled twice, with an interface created
		// between the reads, shows lo-only to the agent read and more to the
		// host read. The identities are equal, so it is refused.
		"one namespace, interface added between reads": {func(f *Files, _ *Expect) { f.HostNetDevIno = f.NetDevIno }, "netns_distinct"},
		"status broken": {func(f *Files, _ *Expect) { f.Status = edit(f.Status, "NoNewPrivs:\t1\n", "") }, "cap_bnd"},
	} {
		f, e := boxFiles(t), boxExpect()
		tc.mutate(&f, &e)
		facts, _ := Readback(f, e)
		require.Equal(t, Failed, status(facts, tc.fact).Status, name)
	}
}

func TestReadbackNeverObservesWhatItCouldNotRead(t *testing.T) {
	f := boxFiles(t)
	f.Status, f.StatusErr = nil, errors.New("EACCES")
	f.NetDev, f.NetDevErr = nil, errors.New("ESRCH")
	facts, _ := Readback(f, boxExpect())
	g := boxFiles(t)
	g.HostNetDevIno, g.HostNetDevErr = 0, errors.New("EACCES")
	hostFacts, _ := Readback(g, boxExpect())
	require.Equal(t, Fact{Fact: "netns_distinct", Status: Unavailable, Source: srcNetDev}, status(hostFacts, "netns_distinct"),
		"an unreadable host identity is unavailable, never observed")
	h := boxFiles(t)
	h.NetDevIno = 0
	noID, _ := Readback(h, boxExpect())
	require.Equal(t, Unavailable, status(noID, "netns_distinct").Status, "an identity never read is unavailable")
	for _, fact := range facts {
		if fact.Source == srcStatus || fact.Source == srcNetDev {
			require.Equal(t, Fact{Fact: fact.Fact, Status: Unavailable, Source: fact.Source}, fact)
		}
	}
}

// G-4: the box capture's read-back passes the verifier's own B5 facts check,
// not this package's idea of it. Before, the read-back emitted
// net_interfaces and a four-uid value, so every Linux receipt failed B5.
func TestTheBoxReadbackPassesTheVerifiersB5(t *testing.T) {
	facts, _ := Readback(boxFiles(t), boxExpect())
	lb := nodeevidence.LaunchBoundary{Agent: nodeevidence.Agent{UID: 1001}, Egress: nodeevidence.Egress{Mode: "none"}}
	for _, x := range facts {
		lb.Readback = append(lb.Readback, nodeevidence.Fact{Fact: x.Fact, Value: x.Value, Status: x.Status, Source: x.Source})
	}
	require.Empty(t, nodeevidence.ReadbackFactFailures(lb))
	lb.Agent.UID = 1002
	require.NotEmpty(t, nodeevidence.ReadbackFactFailures(lb), "the same read-back under another agent uid fails")
}
