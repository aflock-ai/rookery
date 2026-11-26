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
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
)

// Check is one doctor finding: Status is statusPass, statusWarn or statusFail.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

var systemdVersion, polkitVersion = regexp.MustCompile(`^systemd (\d+)`), regexp.MustCompile(`version (\d+)(?:\.(\d+))?`)

const statusPass, statusWarn, statusFail, statusSkip, yama = "pass", "warn", "fail", "skip", "yama"

// Doctor reports whether this host can carry the boundary. It never writes.
func Doctor(h Host) []Check {
	checks := []Check{versionCheck(h, "systemd", systemdVersion, 252), versionCheck(h, "polkit", polkitVersion, 106)}
	checks = append(checks, fileCheck(h, "template", nodeunit.TemplatePath, nodeunit.Template),
		fileCheck(h, "polkit-rule", PolkitRulePath, PolkitRule))
	if b, err := os.ReadFile(h.path("/proc/sys/kernel/yama/ptrace_scope")); err != nil { // #nosec G304 -- fixed path
		checks = append(checks, Check{yama, statusWarn, "Yama not readable: same-uid ptrace is limited only by the dedicated agent uid"})
	} else if n, _ := strconv.Atoi(strings.TrimSpace(string(b))); n < 1 {
		checks = append(checks, Check{yama, statusWarn, "kernel.yama.ptrace_scope is 0"})
	} else {
		checks = append(checks, Check{yama, statusPass, "ptrace_scope " + strings.TrimSpace(string(b))})
	}
	if _, err := os.Stat(h.path("/dev/tpmrm0")); err != nil {
		checks = append(checks, Check{"tpm", statusWarn, "no /dev/tpmrm0: the node key cannot be TPM-resident, so the boundary credits ALPS 1 only"})
	} else {
		checks = append(checks, Check{"tpm", statusPass, "/dev/tpmrm0"})
	}
	return append(checks, tpmAccessCheck(h), ruleLoadedCheck(h), ruleScopedCheck(h), transientCheck(h), sameUIDViewCheck(h), agentSetIDCheck(h))
}

// procViewWhy says why a cilockd whose /proc view is the key cannot answer
// same_uid_outside_unit none-at-launch, so every launch's B9 is unknown.
var procViewWhy = map[string]string{
	nodeevidence.ProcViewPrivatePIDNamespace: "cilockd's /proc belongs to a private PID namespace, so host processes are hidden from it",
	nodeevidence.ProcViewMountinfoUnreadable: "cilockd cannot read /proc/self/mountinfo, so it cannot tell whether hidepid hides processes",
	nodeevidence.ProcViewNoProcMount:         "cilockd sees no proc mount at /proc",
	nodeevidence.ProcViewHidepid:             "/proc is mounted with hidepid as cilockd sees it, so other accounts' processes are hidden from it",
	nodeevidence.ProcViewPID1Unreadable:      "cilockd cannot read /proc/1/status",
}

// sameUIDViewCheck asks the running cilockd what it sees of /proc. Doctor runs as root and
// root's view proves nothing about the node account's (#15246), so the check takes cilockd's
// own answer from node.status, and warns when there is no cilockd to ask.
func sameUIDViewCheck(h Host) Check {
	const name = "same-uid-view"
	st, err := askNodeStatus(h.path(nodeevidence.StatusSocketPath))
	switch {
	case err != nil:
		return Check{name, statusWarn, "could not ask cilockd for its /proc view (" + err.Error() + "); rerun once the node serves"}
	case st.ProcView == "":
		return Check{name, statusWarn, "this cilockd does not report its /proc view; upgrade it and rerun"}
	case st.ProcView == nodeevidence.ProcViewFull:
		return Check{name, statusPass, "cilockd sees every process, so same_uid_outside_unit can be answered"}
	}
	why, ok := procViewWhy[st.ProcView]
	if !ok {
		why = fmt.Sprintf("cilockd reports a /proc view doctor does not know: %q", st.ProcView)
	}
	return Check{name, statusFail, why + "; every launch will record same_uid_outside_unit unknown"}
}

// askNodeStatus sends node.status on the status socket and reads one bounded answer.
func askNodeStatus(path string) (nodeevidence.NodeStatus, error) {
	var st nodeevidence.NodeStatus
	c, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		return st, err
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, werr := io.WriteString(c, `{"type":"`+nodeevidence.MsgNodeStatus+`"}`+"\n"); werr != nil {
		return st, werr
	}
	line, err := bufio.NewReader(io.LimitReader(c, 1<<20)).ReadBytes('\n')
	if err != nil {
		return st, fmt.Errorf("reading node.status: %w", err)
	}
	if err = json.Unmarshal(line, &st); err != nil {
		return st, fmt.Errorf("node.status does not decode: %w", err)
	}
	if st.Type != nodeevidence.MsgNodeStatusRes {
		return st, fmt.Errorf("node.status answered type %q", st.Type)
	}
	return st, nil
}

func versionCheck(h Host, name string, re *regexp.Regexp, min int) Check {
	bin := map[string]string{"systemd": systemctlBin, "polkit": "pkaction"}[name]
	out, err := h.Run(bin, "--version")
	m := re.FindStringSubmatch(string(out))
	if err != nil || m == nil {
		return Check{name, statusFail, fmt.Sprintf("%s --version: %v %q", bin, err, firstLine(out))}
	}
	v, _ := strconv.Atoi(m[1])
	if v == 0 && len(m) > 2 { // polkit 0.x numbers its releases by the minor
		v, _ = strconv.Atoi(m[2])
	}
	if v < min {
		return Check{name, statusFail, fmt.Sprintf("%s: version %d is below %d", firstLine(out), v, min)}
	}
	return Check{name, statusPass, firstLine(out)}
}

func fileCheck(h Host, name, path, want string) Check {
	got, err := os.ReadFile(h.path(path)) // #nosec G304 -- installed boundary files
	switch {
	case err != nil:
		return Check{name, statusFail, path + ": " + err.Error()}
	case !bytes.Equal(got, []byte(want)):
		return Check{name, statusFail, path + " differs from what this cilock installs; run cilock node install"}
	}
	return Check{name, statusPass, path}
}

// The polkit probes run as cilockd. The positive one names cilock-agent@cilockd.service: a
// name the rule matches that no agent can hold, because nodeunit reserves cilockd (UnitName
// refuses it). Every probe is a call that changes nothing even when granted: the instance is
// never running, the other names do not exist, and systemd asks polkit before it acts
// (dbus-unit.c bus_unit_method_start_generic and bus_unit_method_kill, dbus-manager.c
// method_disable_unit_files_generic, v255), so a granted call on an absent unit fails after
// the grant without acting.
var probeUnit = "cilock-agent@" + nodeunit.NodeUser + ".service"

// probeOffNames are names the rule's pattern must not admit: the instance under another unit
// type, the pattern with a prefix, and an unrelated service. None of them exists.
var probeOffNames = []string{
	strings.TrimSuffix(probeUnit, ".service") + ".socket",
	"x" + probeUnit,
	"cilock-doctor-probe.service",
}

const (
	interactive      = "Interactive authentication required."
	accessDenied     = "Access denied"
	transientRefused = "Failed to start transient service unit: "
	needRoot         = "run cilock node doctor as root to probe polkit as cilockd"
)

// probe is one call cilockd makes and the prefix of the line systemctl or systemd-run prints
// when the call is refused (systemctl-start-unit.c, -kill.c, -reset-failed.c, -enable.c, run.c).
type probe struct {
	argv    []string
	refused string
}

const systemctlBin = "systemctl"

// systemctl is a systemctl call that never waits on a password prompt.
func systemctl(args ...string) []string {
	return append([]string{systemctlBin, "--no-ask-password"}, args...)
}

func job(verb, unit string) probe {
	return probe{systemctl(verb, "--", unit), "Failed to " + verb + " " + unit + ": "}
}

// scopeProbes are the rule's near misses: every job verb on every off name, the verbs the rule
// does not grant on the instance it does match, kill and reset-failed on -.mount (the one unit
// every host has loaded, which those two verbs need), and the unit-files action.
func scopeProbes() []probe {
	var ps []probe
	for _, u := range probeOffNames {
		for _, v := range []string{"start", "stop", "restart", "reload", "try-restart"} {
			ps = append(ps, job(v, u))
		}
	}
	return append(ps, job("reload", probeUnit), job("try-restart", probeUnit),
		probe{systemctl("kill", "--kill-whom=main", "--signal=SIGCONT", "--", "-.mount"), "Failed to kill unit -.mount: "},
		probe{systemctl("reset-failed", "--", "-.mount"), "Failed to reset failed state of unit -.mount: "},
		probe{systemctl("disable", "--", probeOffNames[2]), "Failed to disable unit: "})
}

func asNode(h Host, argv ...string) (string, error) {
	out, err := h.Run("runuser", append([]string{"-u", nodeunit.NodeUser, "--"}, argv...)...)
	return firstLine(out), err
}

// refusal runs p and passes only on polkit's prompt (or one of also, refusals systemd makes
// after polkit granted the call); polkit's flat "Access denied" warns; anything else fails.
func refusal(h Host, p probe, also ...string) (string, string) {
	line, err := asNode(h, p.argv...)
	why, refused := strings.CutPrefix(line, p.refused)
	switch {
	case err == nil || !refused:
	case why == interactive:
		return statusPass, line
	case why == accessDenied:
		return statusWarn, line
	default:
		for _, a := range also {
			if why == a {
				return statusPass, line
			}
		}
	}
	return statusFail, line
}

// ruleLoadedCheck asks for the one thing only the rule grants: stopping an agent instance.
// The file on disk proves nothing about what polkit loaded (another rules directory, JS rules
// off, polkit not reloaded); this passes only on systemd carrying the stop out.
func ruleLoadedCheck(h Host) Check {
	const name = "polkit-rule-loaded"
	if h.Euid != 0 {
		return Check{name, statusSkip, needRoot}
	}
	if line, err := asNode(h, job("stop", probeUnit).argv...); err != nil {
		return Check{name, statusFail, "polkit did not let cilockd stop " + probeUnit + ", so the rule is not loaded: " + line}
	}
	return Check{name, statusPass, "cilockd may stop " + probeUnit}
}

// ruleScopedCheck passes only if polkit refuses cilockd every near miss of the rule.
func ruleScopedCheck(h Host) Check {
	const name = "polkit-rule-scoped"
	if h.Euid != 0 {
		return Check{name, statusSkip, needRoot}
	}
	ps := scopeProbes()
	worst := Check{name, statusPass, fmt.Sprintf("polkit refuses cilockd all %d calls outside agent instances", len(ps))}
	for _, p := range ps {
		switch st, line := refusal(h, p); st {
		case statusFail:
			return Check{name, statusFail, "polkit did not refuse cilockd " + strings.Join(p.argv, " ") + ": the rule admits more than agent instances: " + line}
		case statusWarn:
			if worst.Status == statusPass {
				worst = Check{name, statusWarn, strings.Join(p.argv, " ") + " refused for cilockd, but not by polkit's prompt: " + line}
			}
		}
	}
	return worst
}

// transientCheck asks systemd, as cilockd, to start transient root units: one with no name and
// one named like an agent instance. Before systemd 257 polkit sees no unit for the call and
// refuses both; from 257 it sees the name, so the unnamed run-*.service must be refused by
// polkit, and the instance name, which the rule grants, is refused only because the template
// gives it a fragment. Success means the node can run anything as root.
func transientCheck(h Host) Check {
	const name = "transient-unit-refused"
	if h.Euid != 0 {
		return Check{name, statusSkip, needRoot}
	}
	run := []string{"systemd-run", "--no-ask-password", "--quiet", "--wait", "--collect"}
	root := []string{"-p", "User=root", "/bin/true"}
	unnamed := probe{append(append([]string{}, run...), root...), transientRefused}
	named := probe{append(append(append([]string{}, run...), "--unit="+probeUnit), root...), transientRefused}
	worst := Check{name, statusPass, "StartTransientUnit refused for cilockd, unnamed and as " + probeUnit}
	for _, c := range []struct {
		p    probe
		also []string
	}{{unnamed, nil}, {named, []string{"Unit " + probeUnit + " was already loaded or has a fragment file."}}} {
		switch st, line := refusal(h, c.p, c.also...); st {
		case statusFail:
			return Check{name, statusFail, "probe did not show " + strings.Join(c.p.argv, " ") + " refused: " + line}
		case statusWarn:
			if worst.Status == statusPass {
				worst = Check{name, statusWarn, "StartTransientUnit refused for cilockd, but not by polkit's prompt: " + line}
			}
		}
	}
	return worst
}

func firstLine(b []byte) string {
	line, _, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
	return line
}
