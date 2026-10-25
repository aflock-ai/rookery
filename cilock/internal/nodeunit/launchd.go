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

package nodeunit

// The macOS box: one root-owned LaunchDaemon per agent, started by the
// node's connect to its start socket (docs/design/planned/macos-es-observer.md
// section 13 (a) and (b); M1 in cilockd-node-everywhere.md section 8.1).
// launchd.go, not darwin.go-with-a-suffix: the template is rendered and its
// digest checked on every OS. Paths are macOS paths on every host.

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

const (
	// BoxLabelPrefix is the launchd label of every box; the suffix is the
	// agent's user name (B4 darwin: label == prefix + user).
	BoxLabelPrefix = nodeevidence.LabelPrefix
	// DarwinBoxDir holds, root-owned, every agent's start socket and, one
	// directory per agent owned by the node, its report socket.
	DarwinBoxDir = "/var/db/cilockd-box"
	// DarwinObserverPath is the ES observer, installed root-owned beside
	// the cilock binary the box runs (macos-es-observer.md section 10).
	DarwinObserverPath = "/usr/local/libexec/cilockd/cilock-esobs.app/Contents/MacOS/cilock-esobs"
	// DarwinShimPath is the root-owned cilock the observer runs as its child.
	DarwinShimPath = "/usr/local/libexec/cilockd/cilock"

	agentPlaceholder = "@AGENT@"
	// ownerPlaceholder is the start socket's SockPathOwner, the node
	// account's uid, which differs per Mac. It is substituted at install and
	// read back from the live socket at launch, so it is not a receipt
	// field and the published digest is over the template with it
	// unexpanded (macos-es-observer.md section 13 (b)).
	ownerPlaceholder = "@NODE_UID@"
)

// BoxPlistTemplate is the per-agent LaunchDaemon before substitution.
// launchd execs the observer, which opens a descendants ES client before it
// spawns the shim, so the box's first process is born observed; the observer
// connects back to report.sock, which only the node listens on. The start
// socket is the authorisation: owned by the node and mode 0600 (384), so no
// other uid's connect starts the job. Without SockPathOwner and SockPathMode
// launchd makes it root:daemon 0666 and any uid starts the box (M1, variant
// B). No RunAtLoad and no KeepAlive: a box runs only when the node starts it.
//
// The whole box runs as the agent (UserName), the observer included, and
// never as root. The observer opens es_new_descendants_client, which needs
// the ES entitlement but not root or Full Disk Access: measured on macOS
// 27.2 as uid 501 (macos-es-observer.md section 2, the es_hw suite in
// esobserver/hw_darwin_test.go), unlike es_new_client, which returns
// ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED without root (A4 rejects that
// client for this reason). TestBoxPlistNeverRunsAsRoot pins it.
const BoxPlistTemplate = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- com.testifysec.cilock-agent.@AGENT@: the ALPS 2 box for one agent, installed root-owned
     by "cilock node enable-agent". EXPERIMENTAL. Do not edit: a launch receipt names this
     template's digest, and a verifier credits only published digests.
     Design: docs/design/planned/macos-es-observer.md section 13. -->
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>com.testifysec.cilock-agent.@AGENT@</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + DarwinObserverPath + `</string>
		<string>--report-socket</string>
		<string>` + DarwinBoxDir + `/@AGENT@/report.sock</string>
		<string>--</string>
		<string>` + DarwinShimPath + `</string>
		<string>node</string>
		<string>shim</string>
		<string>--instance</string>
		<string>@AGENT@</string>
	</array>
	<key>UserName</key>
	<string>@AGENT@</string>
	<key>EnvironmentVariables</key>
	<dict>
		<key>CILOCK_EXPERIMENTAL_NODE</key>
		<string>1</string>
	</dict>
	<key>Sockets</key>
	<dict>
		<key>start</key>
		<dict>
			<key>SockPathName</key>
			<string>` + DarwinBoxDir + `/@AGENT@.start.sock</string>
			<key>SockPathOwner</key>
			<integer>@NODE_UID@</integer>
			<key>SockPathMode</key>
			<integer>384</integer>
		</dict>
	</dict>
	<key>RunAtLoad</key>
	<false/>
	<key>KeepAlive</key>
	<false/>
	<key>Umask</key>
	<integer>63</integer>
	<key>ExitTimeOut</key>
	<integer>10</integer>
</dict>
</plist>
`

// DarwinCtlSocket is user's ctl.sock on a Mac, in the node-owned box
// directory beside report.sock: the shim connects to it once, before
// sandbox-exec, and keeps that connection across the exec (M8 leg 3,
// macos-es-observer.md section 13.3), so the profile need not allow it.
func DarwinCtlSocket(user string) string { return DarwinBoxDir + "/" + user + "/ctl.sock" }

// DarwinReportSocket is user's report.sock on a Mac, the path the box
// plist hands the observer as --report-socket: the node listens on it before
// it starts the box, and the observer connects back to it (5e part 2).
func DarwinReportSocket(user string) string { return DarwinBoxDir + "/" + user + "/report.sock" }

// DarwinSignSocket is user's sign.sock on a Mac: the one unix path
// SeatbeltProfile lets the agent connect to.
func DarwinSignSocket(user string) string { return DarwinBoxDir + "/" + user + "/sign.sock" }

// BoxPlistTemplateSHA256 is the receipt's plist_template_sha256: the
// lowercase hex SHA-256 of BoxPlistTemplate's bytes, placeholders unexpanded.
func BoxPlistTemplateSHA256() string { return sha256Hex([]byte(BoxPlistTemplate)) }

// BoxLabel returns com.testifysec.cilock-agent.<user>.
func BoxLabel(user string) (string, error) {
	if err := validUser(user); err != nil {
		return "", err
	}
	return BoxLabelPrefix + user, nil
}

// BoxPlistPath is where enable-agent installs user's box.
func BoxPlistPath(user string) (string, error) {
	label, err := BoxLabel(user)
	if err != nil {
		return "", err
	}
	return "/Library/LaunchDaemons/" + label + ".plist", nil
}

// BoxStartSocket is the socket whose connect starts user's box.
func BoxStartSocket(user string) (string, error) {
	if err := validUser(user); err != nil {
		return "", err
	}
	return DarwinBoxDir + "/" + user + ".start.sock", nil
}

// BoxAgentDir is the node-owned directory holding user's report socket.
func BoxAgentDir(user string) (string, error) {
	if err := validUser(user); err != nil {
		return "", err
	}
	return DarwinBoxDir + "/" + user, nil
}

// RenderBoxPlist returns user's box plist: the template with the agent name
// and the node account's uid substituted, and nothing else. The user pattern
// admits no byte XML would read as markup, so the substitution cannot add a
// key. A root node uid is refused: the start socket's owner is the only
// thing that keeps every other uid from starting the box.
func RenderBoxPlist(user string, nodeUID int) (string, error) {
	if err := validUser(user); err != nil {
		return "", err
	}
	if nodeUID <= 0 {
		return "", fmt.Errorf("node uid %d: want the node account's uid, never root", nodeUID)
	}
	return strings.NewReplacer(agentPlaceholder, user, ownerPlaceholder, strconv.Itoa(nodeUID)).Replace(BoxPlistTemplate), nil
}

// BoxProfile is the receipt's profile for user's box: its label and user,
// the published plist template and Seatbelt profile digests, and
// boundary_sha256 from nodeevidence.BoundaryDigestV5, the function B4
// recomputes it with. The node names it only once the installed plist is
// this template rendered for user (nodelaunch's darwin prepare).
func BoxProfile(user string) (nodeevidence.ProfileSeatbelt, error) {
	label, err := BoxLabel(user)
	if err != nil {
		return nodeevidence.ProfileSeatbelt{}, err
	}
	p := nodeevidence.ProfileSeatbelt{Kind: nodeevidence.ProfileKindLaunchdSeatbelt, Label: label, User: user,
		PlistTemplateSHA256: BoxPlistTemplateSHA256(), SeatbeltSHA256: SeatbeltProfileSHA256()}
	if p.BoundarySHA256, err = nodeevidence.BoundaryDigestV5(p); err != nil {
		return nodeevidence.ProfileSeatbelt{}, err
	}
	return p, nil
}
