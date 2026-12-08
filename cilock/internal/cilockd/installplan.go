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

// OwnerSIDPlaceholder stands for the SID of the user who ran the install, the
// one account the owner pipe admits (docs/design/planned/cilockd-windows-service.md).
// The installer substitutes the SID of its own token's user and fails on a
// plan that still carries the placeholder.
const OwnerSIDPlaceholder = "{owner}"

// Service name and the daemon's virtual account (§5.1). There is no second,
// SYSTEM service: it existed to resolve a TCP peer, and with no TCP the owner
// pipe's client token names the caller.
const (
	DaemonServiceName = "cilockd"
	DaemonAccount     = `NT SERVICE\` + DaemonServiceName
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
	OpStopService     = "stop-service"
	OpDeleteService   = "delete-service"
	OpRemoveTree      = "remove-tree"
)

// PlanStep is one action. Path is relative to Root, backslash-separated.
type PlanStep struct {
	Op   string      `json:"op"`
	Root InstallRoot `json:"root,omitempty"`
	Path string      `json:"path,omitempty"`
	SDDL string      `json:"sddl,omitempty"`
	// Content is the file body of a write-install-record step.
	Content string       `json:"content,omitempty"`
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
	// SDDL is the service object's descriptor: who may query, start or stop it.
	SDDL string `json:"sddl,omitempty"`
}

// stateSubdirs are created empty at D2 and written only from D3 on (§5.3).
var stateSubdirs = []string{"principals", "ledger", "keys", "workspaces", "ws-profiles", "allowlist"}

// installDir is the directory name under both known folders.
const installDir = "cilockd"

// daemonCmd is the cilock command group both services run under.
const daemonCmd = "daemon"

// serviceSDDL is the service object's descriptor: the Windows default (SYSTEM and
// Administrators manage it, interactive and service logons query it) plus the
// owner, who may only query it. Without that ACE a client that is not an
// interactive logon cannot ask the service control manager which process is
// cilockd, and `cilock mcp` refuses to send its token to an unverified pipe.
const serviceSDDL = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)(A;;CCLCSWLOCRRC;;;" + OwnerSIDPlaceholder + ")"

// stateRootSDDL is the descriptor of ProgramData\cilockd, which the install
// plan and the install log (made before the plan runs) both create.
func stateRootSDDL(daemon string) string {
	return "O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + daemon + ")"
}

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
		// The state root first: a directory a user planted there refuses the
		// install before it has created anything, and the install record can
		// then name every later step. Anyone may traverse it (bypass traverse
		// checking is granted to all users); nobody but the owners may list.
		PlanStep{Op: OpMkdir, Root: RootProgramData, Path: installDir, SDDL: stateRootSDDL(d)},
		// Administrators write the binary directory; everyone reads and runs it.
		PlanStep{Op: OpMkdir, Root: RootProgramFiles, Path: installDir,
			SDDL: "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)"},
		PlanStep{Op: OpPlaceBinary, Root: RootProgramFiles, Path: under("cilock.exe")},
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
			SDDL:    "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)",
			Content: `{"version":2,"owner_sid":"` + OwnerSIDPlaceholder + `","created":` + CreatedPlaceholder + `}`},
		PlanStep{Op: OpCreateService, Service: &ServicePlan{
			Name: DaemonServiceName, Account: DaemonAccount, Args: []string{daemonCmd, "_serve"},
			StartType: "auto", SIDType: "unrestricted",
			RequiredPrivileges: []string{"SeChangeNotifyPrivilege"}, DependsOn: []string{},
			Environment:    []string{experimentalDaemonGate},
			FailureActions: serviceFailureActions(), FailureResetSecs: 600,
			SDDL: serviceSDDL,
		}},
		PlanStep{Op: OpStartService, Path: DaemonServiceName},
	)
	return steps
}

// WindowsUninstallPlan stops and deletes the service, then removes what the
// install record says the install created under each root, and nothing else
// (a remove-tree step is the record's entries under that root, never the
// directory by name). The state tree holds the daemon's keys, so uninstall says
// so before it runs (the CLI prints each step first) and removes them: a
// reinstall enrolls anew.
func WindowsUninstallPlan() []PlanStep {
	return []PlanStep{
		{Op: OpRequireElevated},
		{Op: OpStopService, Path: DaemonServiceName},
		{Op: OpDeleteService, Path: DaemonServiceName},
		{Op: OpRemoveTree, Root: RootProgramFiles, Path: installDir},
		{Op: OpRemoveTree, Root: RootProgramData, Path: installDir},
	}
}

// PathWithinTree reports whether path is dir or lies under it, compared the
// way Windows compares paths: case-insensitive, either slash, trailing
// separators ignored. An uninstall run from the cilock.exe inside the tree it
// removes cannot finish (a running image is mapped and its file cannot be
// deleted), so the installer refuses that before step 1.
func PathWithinTree(path, dir string) bool {
	norm := func(p string) string {
		return strings.ToLower(strings.TrimRight(strings.ReplaceAll(p, "/", `\`), `\`))
	}
	p, d := norm(path), norm(dir)
	if d == "" {
		return false
	}
	return p == d || strings.HasPrefix(p, d+`\`)
}

// experimentalDaemonGate mirrors the Linux unit: `cilock daemon` exists only
// behind it (cli/daemon.go).
const experimentalDaemonGate = "CILOCK_EXPERIMENTAL_DAEMON=1"

const windowsPlanHeader = `# cilockd install plan for windows: rendered by "cilock daemon render --platform windows".
# EXPERIMENTAL. Design: docs/design/cilockd/windows.md §5.3, §5.5 and docs/design/planned/cilockd-windows-service.md.
# ProgramFiles and ProgramData are known folders, never environment variables.
# {cilockd} is the NT SERVICE\cilockd SID and {owner} the installing user's SID, both resolved at install time.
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
		if s.Content != "" {
			fmt.Fprintf(&b, " content=%s", s.Content)
		}
		if v := s.Service; v != nil {
			fmt.Fprintf(&b, " %s account=\"%s\" cmd=\"%s\" start=%s sid=%s privileges=[%s] depends=[%s] env=[%s] failure=[%s]/%ds sddl=%s",
				v.Name, v.Account, string(RootProgramFiles)+`\`+installDir+`\cilock.exe `+strings.Join(v.Args, " "), v.StartType, v.SIDType,
				strings.Join(v.RequiredPrivileges, ","), strings.Join(v.DependsOn, ","),
				strings.Join(v.Environment, ","), strings.Join(v.FailureActions, ","), v.FailureResetSecs, v.SDDL)
		}
		b.WriteByte('\n')
	}
	return b.String()
}
