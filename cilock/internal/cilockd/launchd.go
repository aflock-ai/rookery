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

// The macOS layout and LaunchDaemon (docs/design/cilockd/macos.md §3.1;
// cilockd.md §2.2 layout table). One place for every path, so the renderer,
// the installer and its tests cannot disagree.
const (
	LaunchdLabel        = "dev.cilock.cilockd"
	LaunchdPlistPath    = "/Library/LaunchDaemons/" + LaunchdLabel + ".plist"
	DarwinServiceUser   = "_cilockd"
	DarwinBinaryDir     = "/usr/local/libexec/cilockd"
	DarwinBinaryPath    = DarwinBinaryDir + "/cilock"
	DarwinStateDir      = "/var/db/cilockd"
	DarwinPublicDir     = "/var/run/cilockd-public"
	DarwinLogDir        = "/var/log/cilockd"
	DarwinLogFile       = DarwinLogDir + "/cilockd.log"
	DarwinInstallRecord = "/Library/Preferences/" + LaunchdLabel + "/install.json"
)

// LaunchdPlist is /Library/LaunchDaemons/dev.cilock.cilockd.plist. It is
// fixed text: nothing an installer reads reaches it, so a golden file pins it
// byte for byte. Every key is one launchd.plist(5) documents. What it leaves
// out is deliberate: no Sockets (the daemon binds 127.0.0.1:7717 itself until
// U15 is measured, macos.md §1.5 decision 2), no EnableTransactions (needs
// cgo, cilockd.md §11.2), no MachServices, and no variable but the listen
// address and the experimental gate the command tree still requires.
const LaunchdPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- dev.cilock.cilockd: rendered by "cilock daemon render", platform darwin. EXPERIMENTAL.
     Design: docs/design/cilockd/macos.md section 3.1. -->
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + LaunchdLabel + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + DarwinBinaryPath + `</string>
		<string>daemon</string>
		<string>_serve</string>
	</array>
	<key>UserName</key>
	<string>` + DarwinServiceUser + `</string>
	<key>GroupName</key>
	<string>` + DarwinServiceUser + `</string>
	<key>EnvironmentVariables</key>
	<dict>
		<key>CILOCKD_LISTEN</key>
		<string>` + ListenAddr + `</string>
		<key>CILOCK_EXPERIMENTAL_DAEMON</key>
		<string>1</string>
	</dict>
	<key>WorkingDirectory</key>
	<string>` + DarwinStateDir + `</string>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>ThrottleInterval</key>
	<integer>10</integer>
	<key>ExitTimeOut</key>
	<integer>30</integer>
	<key>Umask</key>
	<integer>63</integer>
	<key>ProcessType</key>
	<string>Background</string>
	<key>StandardOutPath</key>
	<string>` + DarwinLogFile + `</string>
	<key>StandardErrorPath</key>
	<string>` + DarwinLogFile + `</string>
</dict>
</plist>
`
