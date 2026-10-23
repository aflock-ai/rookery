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

package cilockd

import (
	"fmt"
	"strings"
)

// The Windows install, as data (docs/design/cilockd/windows.md §5.5). Render
// prints it, `install --dry-run` will print it, and install will execute it
// step by step, so what a dry run shows is what runs. Nothing here touches the
// machine and nothing here is OS-specific; it builds and is tested everywhere.

// InstallRoot is a Windows known folder the installer resolves itself
// (SHGetKnownFolderPath). It is never read from an environment variable, which
// the caller of an elevated install controls.
type InstallRoot string

const (
	RootProgramFiles InstallRoot = "ProgramFiles"
	RootProgramData  InstallRoot = "ProgramData"
)

// DaemonSIDPlaceholder stands for the NT SERVICE\cilockd SID in the plan's
// SDDL. The installer substitutes the SID it resolved; an SDDL string that
// still carries the placeholder does not parse, so a missed substitution
// fails the install instead of applying some other descriptor.
const DaemonSIDPlaceholder = "{cilockd}"

// Service names and the daemon's virtual account (§5.1).
const (
	DaemonServiceName = "cilockd"
	PeerServiceName   = "cilockd-peer"
	DaemonAccount     = `NT SERVICE\` + DaemonServiceName
	PeerAccount       = "LocalSystem"
)

// Plan operations, in the order §5.5 runs them.
const (
	OpRequireElevated = "require-elevated"
	OpRefuseEnv       = "refuse-env"
	OpMkdir           = "mkdir"
	OpPlaceBinary     = "place-binary"
	OpWriteRecord     = "write-install-record"
	OpCreateService   = "create-service"
	OpStartService    = "start-service"
)

// PlanStep is one action. Path is relative to Root, backslash-separated.
type PlanStep struct {
	Op      string       `json:"op"`
	Root    InstallRoot  `json:"root,omitempty"`
	Path    string       `json:"path,omitempty"`
	SDDL    string       `json:"sddl,omitempty"`
	Match   string       `json:"match,omitempty"`
	Service *ServicePlan `json:"service,omitempty"`
}

// ServicePlan is what create-service passes to the service control manager.
// RequiredPrivileges is the exact list the service token keeps. It is never
// empty: an empty list leaves the account's defaults in place (U-W2, Windows
// Server 2025: a virtual account given [] kept SeChangeNotify, SeImpersonate,
// SeCreateGlobal and SeIncreaseWorkingSet and read as elevated; given
// [SeChangeNotifyPrivilege] it kept only that and read as not elevated).
type ServicePlan struct {
	Name               string   `json:"name"`
	Account            string   `json:"account"`
	Args               []string `json:"args"`
	StartType          string   `json:"start_type"`
	SIDType            string   `json:"sid_type"`
	RequiredPrivileges []string `json:"required_privileges"`
	DependsOn          []string `json:"depends_on"`
	Environment        []string `json:"environment"`
	FailureActions     []string `json:"failure_actions"`
	FailureResetSecs   int      `json:"failure_reset_seconds"`
}

// stateSubdirs are created empty at D2 and written only from D3 on (§5.3).
var stateSubdirs = []string{"principals", "ledger", "keys", "workspaces", "ws-profiles", "allowlist"}

// installDir is the directory name under both known folders.
const installDir = "cilockd"

// daemonCmd is the cilock command group both services run under.
const daemonCmd = "daemon"

// serviceFailureActions is the bounded-restart analog of the unit's
// StartLimitBurst=3 (unit.go): two restarts, then the third crash in the
// reset window stays down. A fresh slice per call, so no plan shares it.
func serviceFailureActions() []string { return []string{"restart:5s", "restart:5s", "none"} }

// WindowsInstallPlan returns the install steps of §5.5 with the descriptors
// of §5.3. Every DACL is protected (P) and set when the object is created.
func WindowsInstallPlan() []PlanStep {
	d := DaemonSIDPlaceholder
	under := func(name string) string { return installDir + `\` + name }
	steps := make([]PlanStep, 0, 12+len(stateSubdirs))
	steps = append(steps,
		PlanStep{Op: OpRequireElevated},
		PlanStep{Op: OpRefuseEnv, Match: "CILOCK*"},
		// Administrators write the binary directory; everyone reads and runs it.
		PlanStep{Op: OpMkdir, Root: RootProgramFiles, Path: installDir,
			SDDL: "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)"},
		PlanStep{Op: OpPlaceBinary, Root: RootProgramFiles, Path: under("cilock.exe")},
		// The state root: anyone may traverse (bypass traverse checking is
		// granted to all users), nobody but the owners may list.
		PlanStep{Op: OpMkdir, Root: RootProgramData, Path: installDir,
			SDDL: "O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + d + ")"},
	)
	for _, sub := range stateSubdirs {
		steps = append(steps, PlanStep{Op: OpMkdir, Root: RootProgramData, Path: under(sub),
			SDDL: "O:" + d + "G:SYD:P(A;OICI;FA;;;" + d + ")(A;OICI;FA;;;SY)"})
	}
	steps = append(steps,
		PlanStep{Op: OpMkdir, Root: RootProgramData, Path: under("public"),
			SDDL: "O:" + d + "G:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;" + d + ")(A;OICI;FR;;;BU)"},
		PlanStep{Op: OpMkdir, Root: RootProgramData, Path: under("logs"),
			SDDL: "O:" + d + "G:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;" + d + ")(A;OICI;FR;;;BA)"},
		PlanStep{Op: OpWriteRecord, Root: RootProgramData, Path: under("install.json"),
			SDDL: "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)"},
		PlanStep{Op: OpCreateService, Service: &ServicePlan{
			Name: PeerServiceName, Account: PeerAccount, Args: []string{daemonCmd, "_peer"},
			StartType: "auto", SIDType: "unrestricted",
			RequiredPrivileges: []string{"SeDebugPrivilege"}, DependsOn: []string{},
			Environment:    []string{experimentalDaemonGate},
			FailureActions: serviceFailureActions(), FailureResetSecs: 600,
		}},
		PlanStep{Op: OpCreateService, Service: &ServicePlan{
			Name: DaemonServiceName, Account: DaemonAccount, Args: []string{daemonCmd, "_serve"},
			StartType: "auto", SIDType: "unrestricted",
			RequiredPrivileges: []string{"SeChangeNotifyPrivilege"}, DependsOn: []string{PeerServiceName},
			Environment:    []string{"CILOCKD_LISTEN=" + ListenAddr, experimentalDaemonGate},
			FailureActions: serviceFailureActions(), FailureResetSecs: 600,
		}},
		PlanStep{Op: OpStartService, Path: PeerServiceName},
		PlanStep{Op: OpStartService, Path: DaemonServiceName},
	)
	return steps
}

// experimentalDaemonGate mirrors the Linux unit: `cilock daemon` exists only
// behind it (cli/daemon.go).
const experimentalDaemonGate = "CILOCK_EXPERIMENTAL_DAEMON=1"

const windowsPlanHeader = `# cilockd install plan for windows: rendered by "cilock daemon render --platform windows".
# EXPERIMENTAL. Design: docs/design/cilockd/windows.md §5.3, §5.5. Executed by nothing yet.
# ProgramFiles and ProgramData are known folders, never environment variables.
# {cilockd} is the NT SERVICE\cilockd SID, resolved at install time.
`

// renderWindowsPlan is the text form: one numbered line per step.
func renderWindowsPlan(steps []PlanStep) string {
	var b strings.Builder
	b.WriteString(windowsPlanHeader)
	for i, s := range steps {
		fmt.Fprintf(&b, "%2d %s", i+1, s.Op)
		if s.Root != "" {
			fmt.Fprintf(&b, " %s\\%s", s.Root, s.Path)
		} else if s.Path != "" {
			fmt.Fprintf(&b, " %s", s.Path)
		}
		if s.Match != "" {
			fmt.Fprintf(&b, " %s", s.Match)
		}
		if s.SDDL != "" {
			fmt.Fprintf(&b, " %s", s.SDDL)
		}
		if v := s.Service; v != nil {
			fmt.Fprintf(&b, " %s account=\"%s\" cmd=\"%s\" start=%s sid=%s privileges=[%s] depends=[%s] env=[%s] failure=[%s]/%ds",
				v.Name, v.Account, string(RootProgramFiles)+`\`+installDir+`\cilock.exe `+strings.Join(v.Args, " "), v.StartType, v.SIDType,
				strings.Join(v.RequiredPrivileges, ","), strings.Join(v.DependsOn, ","),
				strings.Join(v.Environment, ","), strings.Join(v.FailureActions, ","), v.FailureResetSecs)
		}
		b.WriteByte('\n')
	}
	return b.String()
}
