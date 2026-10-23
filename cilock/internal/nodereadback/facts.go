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

package nodereadback

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

// Fact statuses (plan Appendix B). Unavailable is never read as "not detected".
const (
	Observed    = "observed"
	Configured  = "configured"
	Unavailable = "unavailable"
	Failed      = "failed"
)

// Fact is one readback[] entry of launch-boundary/v1.
type Fact struct {
	Fact   string `json:"fact"`
	Value  string `json:"value"`
	Status string `json:"status"`
	Source string `json:"source"`
}

// Denied is one denied[] entry of launch-boundary/v1.
type Denied struct {
	Path   string `json:"path"`
	Kind   string `json:"kind"`
	Status string `json:"status"`
	Source string `json:"source"`
}

// DeniedPath names a path the profile hides and why.
type DeniedPath struct{ Path, Kind string }

// Files is one snapshot of the agent's /proc entries and the host's
// /proc/1/mountinfo, each with its read error, and the network namespace
// identities of the agent and of PID 1 (NetDevIno, HostNetDevIno). DeniedReal is each
// RequiredDeniedPaths entry resolved on the host between two reads of the
// host table that agree; when they do not, or a path cannot be resolved,
// HostMountinfoErr says so and the host view is unavailable.
type Files struct {
	Status, Cgroup, Mountinfo, NetDev []byte
	StatusErr, CgroupErr              error
	MountinfoErr, NetDevErr           error
	HostMountinfo                     []byte
	HostMountinfoErr                  error
	// HostMountinfoBefore is PID 1's table read before the agent's; Mounts
	// lists the devs of both host reads (F1d).
	HostMountinfoBefore    []byte
	HostMountinfoBeforeErr error
	// NetDevIno is the inode of the agent's net/dev, fstat'ed on the
	// descriptor its bytes were read from, and HostNetDevIno that of
	// /proc/1/net/dev. procfs gives each network namespace its own net/
	// entries, so the two are equal exactly when the namespaces are (measured,
	// alps2-linux-v5.md G-4). 0 means unknown.
	NetDevIno, HostNetDevIno uint64
	HostNetDevErr            error
	DeniedReal               []nodeevidence.DeniedReal
}

// Expect is what the launch says must hold.
type Expect struct {
	UID          uint64
	ControlGroup string // systemd's ControlGroup for the unit
	Denied       []DeniedPath
}

const (
	srcStatus    = "node:/proc/status"
	srcCgroup    = "node:/proc/cgroup"
	srcNetDev    = "node:/proc/net/dev"
	srcMountinfo = "node:/proc/mountinfo"
)

// Readback turns one snapshot into receipt facts. A fact the node could not
// read or parse is unavailable or failed, never observed. Every denied entry
// is unavailable: the verifier judges it from Mounts.
func Readback(f Files, want Expect) ([]Fact, []Denied) {
	var facts []Fact
	st, err := parsed(f.StatusErr, f.Status, ParseStatus)
	statusFact := func(name, value string, ok bool) {
		facts = append(facts, judged(name, value, ok, err, f.StatusErr, srcStatus))
	}
	statusFact("no_new_privs", strconv.FormatUint(st.NoNewPrivs, 10), st.NoNewPrivs == 1)
	for _, c := range []string{"CapBnd", "CapEff", "CapAmb", "CapPrm", "CapInh"} {
		statusFact("cap_"+strings.ToLower(c[3:]), strconv.FormatUint(st.Caps[c], 16), st.Caps[c] == 0)
	}
	// B5 compares uid to agent.uid as one number, so the value is that number
	// when real, effective, saved and filesystem uid all equal it, and all
	// four otherwise (failed, so B5 refuses it either way).
	uidOK := st.UID == [4]uint64{want.UID, want.UID, want.UID, want.UID}
	uid := fmt.Sprint(st.UID[0], st.UID[1], st.UID[2], st.UID[3])
	if uidOK {
		uid = strconv.FormatUint(want.UID, 10)
	}
	statusFact("uid", uid, uidOK)
	seccomp := judged("seccomp", strconv.FormatUint(st.Seccomp, 10), st.Seccomp == 2, err, f.StatusErr, srcStatus)
	if seccomp.Status == Observed {
		seccomp.Status = Configured // mode 2, a filter; its content is not credited
	}
	facts = append(facts, seccomp)

	cg, cgErr := parsed(f.CgroupErr, f.Cgroup, ParseCgroup)
	facts = append(facts, judged("cgroup", cg, cg == want.ControlGroup, cgErr, f.CgroupErr, srcCgroup))

	facts = append(facts, netnsDistinct(f))

	denied := make([]Denied, 0, len(want.Denied))
	for _, d := range want.Denied {
		denied = append(denied, Denied{Path: d.Path, Kind: d.Kind, Status: Unavailable, Source: srcMountinfo})
	}
	return facts, denied
}

// netnsDistinct is B5's netns_distinct. An unprivileged node cannot read
// /proc/<pid>/ns/net (EACCES without CAP_SYS_PTRACE), but it can fstat
// net/dev, whose inode is per network namespace: the identity is compared,
// not interface lists sampled at two moments, so no interface created or
// removed between the reads can make one namespace look like two. The agent
// must also see only lo. An identity that could not be read is unavailable,
// never observed.
func netnsDistinct(f Files) Fact {
	agent, err := parsed(f.NetDevErr, f.NetDev, ParseNetDev)
	readErr := f.NetDevErr
	if readErr == nil {
		readErr = f.HostNetDevErr
	}
	if readErr == nil && (f.NetDevIno == 0 || f.HostNetDevIno == 0) {
		readErr = errors.New("network namespace identity not read")
	}
	onlyLo := len(agent) == 1 && agent[0] == "lo"
	distinct := onlyLo && f.NetDevIno != f.HostNetDevIno
	return judged(nodeevidence.FactNetnsDistinct, strconv.FormatBool(distinct), distinct, err, readErr, srcNetDev)
}

// parsed runs parse only when the read succeeded, and reports either error.
func parsed[T any](readErr error, b []byte, parse func([]byte) (T, error)) (T, error) {
	if readErr != nil {
		var zero T
		return zero, readErr
	}
	return parse(b)
}

// judged maps a value to its status: unavailable when the read failed, failed
// when the bytes did not parse or the value is wrong, observed otherwise.
func judged(name, value string, ok bool, err, readErr error, source string) Fact {
	switch {
	case readErr != nil:
		return Fact{Fact: name, Status: Unavailable, Source: source}
	case err != nil:
		return Fact{Fact: name, Status: Failed, Source: source}
	case !ok:
		return Fact{Fact: name, Value: value, Status: Failed, Source: source}
	}
	return Fact{Fact: name, Value: value, Status: Observed, Source: source}
}
