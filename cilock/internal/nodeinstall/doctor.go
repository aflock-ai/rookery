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
	"bytes"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
)

// Check is one doctor finding: Status is statusPass, statusWarn or statusFail.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

var systemdVersion, polkitVersion = regexp.MustCompile(`^systemd (\d+)`), regexp.MustCompile(`version (\d+)(?:\.(\d+))?`)

const statusPass, statusWarn, statusFail, yama = "pass", "warn", "fail", "yama"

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
	return append(checks, transientCheck(h))
}

func versionCheck(h Host, name string, re *regexp.Regexp, min int) Check {
	bin := map[string]string{"systemd": "systemctl", "polkit": "pkaction"}[name]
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

// transientRefused is systemd-run's whole report when StartTransientUnit itself was refused;
// the first half names the call, so a refused bus connection or runuser cannot match it.
const transientRefused = "Failed to start transient service unit: "

// transientCheck asks systemd, as cilock-node, to start a transient root unit. It passes only
// on polkit's refusal of that call, measured on the box as "Interactive authentication
// required."; success means the node can run anything as root, and any other answer proves
// nothing about the rule. "Access denied" for the call is refused but not by this rule: warn.
func transientCheck(h Host) Check {
	const name = "transient-unit-refused"
	if h.Euid != 0 {
		return Check{name, "skip", "run cilock node doctor as root to probe polkit as cilock-node"}
	}
	out, err := h.Run("runuser", "-u", nodeunit.NodeUser, "--", "systemd-run", "--no-ask-password", "--quiet",
		"--wait", "--collect", "-p", "User=root", "/bin/true")
	text := strings.TrimSpace(string(out))
	switch {
	case err == nil:
		return Check{name, statusFail, "cilock-node started a transient unit as root: the polkit rule makes the node root"}
	case text == transientRefused+"Interactive authentication required.":
		return Check{name, statusPass, "StartTransientUnit refused for cilock-node by polkit"}
	case text == transientRefused+"Access denied":
		return Check{name, statusWarn, "StartTransientUnit refused for cilock-node, but not by polkit's prompt: " + text}
	}
	return Check{name, statusFail, "probe did not show StartTransientUnit refused: " + firstLine([]byte(text))}
}

func firstLine(b []byte) string {
	line, _, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
	return line
}
