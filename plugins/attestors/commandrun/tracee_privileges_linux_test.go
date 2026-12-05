// jade:ring local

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

package commandrun

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// keepBuildPrivileged is CILOCK_TRACEE_USER=inherit for a test whose traced
// build needs a capability (mount, chroot, a raw socket): under a root
// tracer the build otherwise starts with none, and the test skips.
func keepBuildPrivileged(t *testing.T) {
	t.Helper()
	t.Setenv(traceeUserEnv, traceeUserInherit)
}

// fakeTraceeHost is a traceeHost with its calls counted.
type fakeTraceeHost struct {
	env        map[string]string
	held       uint64
	privs      threadPrivs
	hardenErr  error
	hardened   int
	sudoCalled int
}

// cleanThread is the read-back of a thread the drop fully applied to.
var cleanThread = threadPrivs{read: true, noNewPrivs: true}

func (f *fakeTraceeHost) host(euid int) traceeHost {
	return traceeHost{
		euid: euid, uid: euid, gid: 4242, held: f.held,
		getenv: func(k string) string { return f.env[k] },
		harden: func() (threadPrivs, error) { f.hardened++; return f.privs, f.hardenErr },
		sudoDrop: func(c *exec.Cmd) {
			f.sudoCalled++
			applySudoCredentialForTest(c, f.env)
		},
	}
}

// applySudoCredentialForTest is what applyTraceePrivilegeDrop does to the
// command under sudo, without its os.Getuid gate: the credential, and the
// setpriv wrapper.
func applySudoCredentialForTest(c *exec.Cmd, env map[string]string) {
	u, g, _ := sudoInvoker(func(k string) string { return env[k] })
	c.SysProcAttr.Credential = &syscall.Credential{Uid: u, Gid: g, NoSetGroups: true}
	c.Args = append([]string{"/usr/bin/setpriv", "--no-new-privs", "--"}, c.Args...)
	c.Path = "/usr/bin/setpriv"
}

func TestParseTraceeUser(t *testing.T) {
	for _, v := range []string{"1000:1000", "0:0", "65534:65534", "4294967294:1"} {
		if _, _, err := parseTraceeUser(v); err != nil {
			t.Errorf("parseTraceeUser(%q): %v", v, err)
		}
	}
	// Everything a strict uid:gid parser must refuse: a name (looked up in the
	// build's own passwd), one id, empty halves, signs, spaces, -1 (setuid's
	// "no change"), past uint32, a third field.
	for _, v := range []string{"", "1000", "1000:", ":1000", "root:root", "-1:0", "0:-1", "+1:1", " 1:1", "1:1 ",
		"4294967295:0", "0:4294967295", "4294967296:0", "1:1:1", "0x10:0", "1000:abc", "inherit:0"} {
		if _, _, err := parseTraceeUser(v); err == nil {
			t.Errorf("parseTraceeUser(%q) accepted a value that is not <uid>:<gid>", v)
		}
	}
}

// TestTracedDropRootWithoutSudoKeepsUIDZeroAndNoCapabilities is the
// container case: root, no SUDO_UID. The thread is hardened, the build keeps
// uid 0, and the exec target is not rewritten (no setpriv wrapper).
func TestTracedDropRootWithoutSudoKeepsUIDZeroAndNoCapabilities(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"no sudo":         {},
		"sudo uid 0":      {"SUDO_UID": "0", "SUDO_GID": "0"},
		"sudo uid junk":   {"SUDO_UID": "abc", "SUDO_GID": "1000"},
		"sudo gid absent": {"SUDO_UID": "1000"},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeTraceeHost{env: env, privs: cleanThread}
			c := exec.Command("/bin/true")
			path, args := c.Path, slices.Clone(c.Args)
			rec, err := dropTracedPrivilegesWith(c, f.host(0))
			if err != nil {
				t.Fatal(err)
			}
			if rec.Drop != TraceeDropRootCapless || *rec.UID != 0 || *rec.GID != 4242 {
				t.Errorf("record %+v, want root-capless uid 0 gid 4242", rec)
			}
			if f.hardened != 1 || f.sudoCalled != 0 {
				t.Errorf("hardened %d times, sudo drop %d times; want 1 and 0", f.hardened, f.sudoCalled)
			}
			if c.SysProcAttr.Credential != nil {
				t.Errorf("credential set: %+v", c.SysProcAttr.Credential)
			}
			if c.Path != path || !slices.Equal(c.Args, args) {
				t.Errorf("exec target rewritten to %s %v", c.Path, c.Args)
			}
			if rec.NoNewPrivs == nil || !*rec.NoNewPrivs || rec.CapBounding == nil || len(*rec.CapBounding) != 0 {
				t.Errorf("record does not carry the read-back: %+v", rec)
			}
		})
	}
}

// TestTracedDropRefusesWhatTheReadBackDoesNotProve: every dimension the
// verdict depends on, one at a time, must refuse the start.
func TestTracedDropRefusesWhatTheReadBackDoesNotProve(t *testing.T) {
	cases := map[string]threadPrivs{
		"unreadable":     {},
		"no nnp":         {read: true},
		"inheritable":    {read: true, noNewPrivs: true, inheritable: 1 << 21},
		"ambient":        {read: true, noNewPrivs: true, ambient: 1 << 39},
		"bounding":       {read: true, noNewPrivs: true, bounding: 1 << 21},
		"bounding high":  {read: true, noNewPrivs: true, bounding: 1 << 40},
		"everything set": {read: true, bounding: ^uint64(0), inheritable: ^uint64(0), ambient: ^uint64(0)},
	}
	for name, p := range cases {
		for _, env := range []map[string]string{{}, {traceeUserEnv: "0:0"}} {
			t.Run(name+"/"+env[traceeUserEnv], func(t *testing.T) {
				f := &fakeTraceeHost{env: env, privs: p, hardenErr: errors.New("EPERM")}
				rec, err := dropTracedPrivilegesWith(exec.Command("/bin/true"), f.host(0))
				if err == nil {
					t.Fatalf("a uid-0 build was admitted on read-back %+v: %+v", p, rec)
				}
				if rec != nil {
					t.Errorf("a refused drop returned a record: %+v", rec)
				}
			})
		}
	}
}

// TestTracedDropOverrideUser: CILOCK_TRACEE_USER sets the credential with no
// supplementary groups (root's include disk) and hardens the thread. A
// bounding set it could not empty is refused even for a non-zero uid: with
// SECBIT_NO_SETUID_FIXUP inherited the setuid keeps the permitted set, and a
// file-capability program would keep what the bounding set still allows.
func TestTracedDropOverrideUser(t *testing.T) {
	f := &fakeTraceeHost{env: map[string]string{traceeUserEnv: "1000:1001", "SUDO_UID": "2000", "SUDO_GID": "2000"},
		privs: cleanThread}
	c := exec.Command("/bin/true")
	rec, err := dropTracedPrivilegesWith(c, f.host(0))
	if err != nil {
		t.Fatal(err)
	}
	cred := c.SysProcAttr.Credential
	if cred == nil || cred.Uid != 1000 || cred.Gid != 1001 || cred.NoSetGroups || cred.Groups == nil || len(cred.Groups) != 0 {
		t.Fatalf("credential %+v, want 1000:1001 and an empty group list that is set", cred)
	}
	if rec.Drop != TraceeDropUser || *rec.UID != 1000 || *rec.GID != 1001 || f.hardened != 1 || f.sudoCalled != 0 {
		t.Errorf("record %+v, hardened %d, sudo %d", rec, f.hardened, f.sudoCalled)
	}
	if c.Path != "/bin/true" {
		t.Errorf("exec target rewritten to %s", c.Path)
	}
	for _, p := range []threadPrivs{{read: true}, {read: true, noNewPrivs: true, ambient: 1}, {read: true, noNewPrivs: true, inheritable: 1},
		{read: true, noNewPrivs: true, bounding: 1 << 21}, {read: true, noNewPrivs: true, bounding: ^uint64(0)}, {}} {
		f := &fakeTraceeHost{env: map[string]string{traceeUserEnv: "1000:1000"}, privs: p}
		if _, err := dropTracedPrivilegesWith(exec.Command("/bin/true"), f.host(0)); err == nil {
			t.Errorf("override admitted read-back %+v", p)
		}
	}
}

func TestTracedDropOverrideRefusedWhenNotRootOrMalformed(t *testing.T) {
	f := &fakeTraceeHost{env: map[string]string{traceeUserEnv: "1000:1000"}, privs: cleanThread}
	if _, err := dropTracedPrivilegesWith(exec.Command("/bin/true"), f.host(1000)); err == nil || !strings.Contains(err.Error(), "needs cilock to run as root") {
		t.Errorf("non-root override: %v", err)
	}
	f = &fakeTraceeHost{env: map[string]string{traceeUserEnv: "builder"}, privs: cleanThread}
	if _, err := dropTracedPrivilegesWith(exec.Command("/bin/true"), f.host(0)); err == nil {
		t.Error("a user name was accepted")
	}
	if f.hardened != 0 {
		t.Error("a refused override still hardened the thread")
	}
}

func TestTracedDropInheritIsRecordedNotApplied(t *testing.T) {
	f := &fakeTraceeHost{env: map[string]string{traceeUserEnv: traceeUserInherit}, privs: cleanThread}
	c := exec.Command("/bin/true")
	rec, err := dropTracedPrivilegesWith(c, f.host(0))
	if err != nil {
		t.Fatal(err)
	}
	if rec.Drop != TraceeDropInherited || *rec.UID != 0 || f.hardened != 0 || c.SysProcAttr.Credential != nil {
		t.Errorf("record %+v hardened %d credential %+v", rec, f.hardened, c.SysProcAttr.Credential)
	}
}

// TestTracedDropSudoPathIsUnchanged: root with a real sudo invoker takes the
// existing drop (credential and setpriv wrapper), and the thread is hardened
// as for every other drop, with the same refusal.
func TestTracedDropSudoPathIsUnchanged(t *testing.T) {
	f := &fakeTraceeHost{env: map[string]string{"SUDO_UID": "1000", "SUDO_GID": "1000"}, privs: cleanThread}
	c := exec.Command("/bin/true")
	rec, err := dropTracedPrivilegesWith(c, f.host(0))
	if err != nil {
		t.Fatal(err)
	}
	if f.sudoCalled != 1 || f.hardened != 1 {
		t.Errorf("sudo drop %d, hardened %d; want 1 and 1", f.sudoCalled, f.hardened)
	}
	if rec.Drop != TraceeDropSudo || *rec.UID != 1000 || *rec.GID != 1000 || rec.NoNewPrivs == nil || !*rec.NoNewPrivs {
		t.Errorf("record %+v", rec)
	}
	f = &fakeTraceeHost{env: map[string]string{"SUDO_UID": "1000", "SUDO_GID": "1000"},
		privs: threadPrivs{read: true, noNewPrivs: true, bounding: 1 << 21}}
	if _, err := dropTracedPrivilegesWith(exec.Command("/bin/true"), f.host(0)); err == nil {
		t.Error("a sudo drop with a bounding set left was admitted")
	}
	// A sudo drop that did not take is a refusal, never a privileged start.
	f = &fakeTraceeHost{env: map[string]string{"SUDO_UID": "1000", "SUDO_GID": "1000"}}
	h := f.host(0)
	h.sudoDrop = func(*exec.Cmd) {}
	if _, err := dropTracedPrivilegesWith(exec.Command("/bin/true"), h); err == nil {
		t.Error("a sudo drop that set no credential was admitted")
	}
}

// TestTracedDropNonRootIsUnchanged: not root, nothing is touched.
func TestTracedDropNonRootIsUnchanged(t *testing.T) {
	for _, env := range []map[string]string{{}, {"SUDO_UID": "1000", "SUDO_GID": "1000"}} {
		f := &fakeTraceeHost{env: env, privs: cleanThread}
		c := exec.Command("/bin/true")
		rec, err := dropTracedPrivilegesWith(c, f.host(1000))
		if err != nil {
			t.Fatal(err)
		}
		if rec.Drop != TraceeDropNone || *rec.UID != 1000 || f.hardened != 0 || f.sudoCalled != 0 ||
			c.SysProcAttr.Credential != nil || c.Path != "/bin/true" {
			t.Errorf("non-root: record %+v hardened %d sudo %d cmd %s", rec, f.hardened, f.sudoCalled, c.Path)
		}
	}
}

// TestTracedDropNonRootHoldingCapabilitiesIsHardened is #25179: a non-root
// cilock that holds capabilities it did not get from file capabilities
// (systemd AmbientCapabilities=) takes the hardened drop, keeps its uid, and
// records it; one that cannot empty the bounding set is refused with the
// remedy. Any held set counts, inheritable alone included.
func TestTracedDropNonRootHoldingCapabilitiesIsHardened(t *testing.T) {
	for _, held := range []uint64{1 << 39, 1 << 21, ^uint64(0)} {
		f := &fakeTraceeHost{env: map[string]string{"SUDO_UID": "2000", "SUDO_GID": "2000"}, held: held, privs: cleanThread}
		c := exec.Command("/bin/true")
		rec, err := dropTracedPrivilegesWith(c, f.host(1000))
		if err != nil {
			t.Fatal(err)
		}
		if rec.Drop != TraceeDropAmbient || *rec.UID != 1000 || f.hardened != 1 || f.sudoCalled != 0 ||
			c.SysProcAttr.Credential != nil || c.Path != "/bin/true" || rec.NoNewPrivs == nil || !*rec.NoNewPrivs {
			t.Errorf("held %#x: record %+v hardened %d sudo %d cmd %s", held, rec, f.hardened, f.sudoCalled, c.Path)
		}
	}
	f := &fakeTraceeHost{held: 1 << 39, privs: threadPrivs{read: true, noNewPrivs: true, bounding: 1 << 39}}
	rec, err := dropTracedPrivilegesWith(exec.Command("/bin/true"), f.host(1000))
	if err == nil || rec != nil || !strings.Contains(err.Error(), "bounding set") ||
		!strings.Contains(err.Error(), "AmbientCapabilities") {
		t.Fatalf("bounding set kept: record %+v err %v, want refused naming the remedy", rec, err)
	}
}

// TestTracedDropRealNonRoot runs the real entry point as the unprivileged
// test user: the record says none and the command is untouched.
func TestTracedDropRealNonRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("asserts the unprivileged path; running as root")
	}
	t.Setenv(traceeUserEnv, "")
	r := New()
	c := exec.Command("/bin/true")
	if err := r.dropTracedPrivileges(c); err != nil {
		t.Fatal(err)
	}
	if r.tracee == nil || r.tracee.Drop != TraceeDropNone || c.Path != "/bin/true" ||
		(c.SysProcAttr != nil && c.SysProcAttr.Credential != nil) {
		t.Errorf("non-root run changed: record %+v cmd %s", r.tracee, c.Path)
	}
}

// TestTraceeIdentityEnvNeverKeepsRootsHome: a build dropped to another uid
// gets that uid's HOME, USER and LOGNAME, or none of them when the uid has no
// passwd entry; every other variable is kept.
func TestTraceeIdentityEnvNeverKeepsRootsHome(t *testing.T) {
	rootEnv := []string{"HOME=/root", "USER=root", "LOGNAME=root", "PATH=/usr/bin", "HOMEDIR=kept"}
	c := exec.Command("/bin/true")
	c.Env = slices.Clone(rootEnv)
	setTraceeIdentityEnv(c, 4000000000) // no passwd entry anywhere
	if !slices.Equal(c.Env, []string{"PATH=/usr/bin", "HOMEDIR=kept"}) {
		t.Errorf("uid without a passwd entry: env %v, want the identity variables removed and the rest kept", c.Env)
	}
	self, err := user.Current()
	if err != nil {
		t.Skipf("no passwd entry for the test user: %v", err)
	}
	uid, _ := strconv.ParseUint(self.Uid, 10, 32)
	c.Env = slices.Clone(rootEnv)
	setTraceeIdentityEnv(c, uint32(uid))
	want := []string{"PATH=/usr/bin", "HOMEDIR=kept", "HOME=" + self.HomeDir, "USER=" + self.Username, "LOGNAME=" + self.Username}
	if !slices.Equal(c.Env, want) {
		t.Errorf("env %v, want %v", c.Env, want)
	}

	f := &fakeTraceeHost{env: map[string]string{traceeUserEnv: "4000000000:1"}, privs: cleanThread}
	c = exec.Command("/bin/true")
	c.Env = slices.Clone(rootEnv)
	if _, err := dropTracedPrivilegesWith(c, f.host(0)); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(c.Env, "HOME=/root") {
		t.Errorf("CILOCK_TRACEE_USER build kept root's HOME: %v", c.Env)
	}
}

func TestParseThreadPrivs(t *testing.T) {
	full := "Name:\tx\nCapInh:\t0000000000000000\nCapPrm:\t000001ffffffffff\nCapEff:\t000001ffffffffff\n" +
		"CapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\n"
	p, err := parseThreadPrivs(full)
	if err != nil || !p.read || !p.noNewPrivs || p.bounding != 0 {
		t.Fatalf("parse %+v %v", p, err)
	}
	for _, drop := range []string{"CapBnd", "CapInh", "CapAmb", "NoNewPrivs"} {
		var kept []string
		for _, l := range strings.Split(full, "\n") {
			if !strings.HasPrefix(l, drop+":") {
				kept = append(kept, l)
			}
		}
		if p, err := parseThreadPrivs(strings.Join(kept, "\n")); err == nil || p.read {
			t.Errorf("status without %s was read as complete", drop)
		}
	}
	if _, err := parseThreadPrivs(strings.Replace(full, "CapBnd:\t0000000000000000", "CapBnd:\tzz", 1)); err == nil {
		t.Error("a bad mask was accepted")
	}
}

// TestAFailedTracedBuildStillRecordsItsTracee: a build that exits non-zero is
// still a signed command-run (exitOutcome), so it carries _meta.host.tracer and
// _meta.host.tracee as a passing one does. A verifier that proves who the build
// ran as (vhcapture's per-build check) otherwise finds no record on exactly the
// runs it cannot keep, and cannot tell a failed build from a cilock that never
// dropped. Root and non-root alike: root records its drop, non-root "none".
func TestAFailedTracedBuildStillRecordsItsTracee(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e")
	}
	t.Setenv(EnvVarTraceMode, "ptrace")
	t.Setenv(traceeUserEnv, "")
	rc, err := attestTraced(t, []string{"/bin/sh", "-c", "exit 3"})
	if err == nil || rc.ExitCode != 3 {
		t.Fatalf("attest of a build that exits 3: err %v, exit %d", err, rc.ExitCode)
	}
	if rc.host == nil || rc.host.Tracer == nil || rc.host.Tracer.Backend == "" {
		t.Fatalf("no _meta.host.tracer on a failed build: %+v", rc.host)
	}
	if rc.host.Tracee == nil || rc.host.Tracee.Drop == "" || rc.host.Tracee.Drop != rc.tracee.Drop {
		t.Fatalf("no _meta.host.tracee on a failed build: %+v", rc.host.Tracee)
	}
	// What a verifier reads: the signed predicate, not the struct.
	b, err := json.Marshal(rc)
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		Meta struct {
			Host struct {
				Tracer, Tracee map[string]any
			} `json:"host"`
		} `json:"_meta"`
	}
	if err := json.Unmarshal(b, &wire); err != nil || wire.Meta.Host.Tracer["backend"] == nil || wire.Meta.Host.Tracee["drop"] != rc.tracee.Drop {
		t.Fatalf("the predicate of a failed build lacks _meta.host.tracer or .tracee (%v): %s", err, b)
	}
}
