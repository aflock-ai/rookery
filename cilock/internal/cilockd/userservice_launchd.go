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

// The macOS login service: a per-user LaunchAgent in the gui domain (#25561).
// No build tag, like the rest of the plan.

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// UserServiceLabel is the LaunchAgent's label. It is the label the hand-written
// agent of 2026-12-10 used, so an install finds that agent at the same path
// and names it, rather than starting a second daemon beside it.
const UserServiceLabel = "com.testifysec.cilockd"

// launchctl is the absolute path of launchd's control tool.
const launchctl = "/bin/launchctl"

// launchdNoSuchService is launchctl's exit status when the domain has no
// service by that name ("Could not find service").
const launchdNoSuchService = 113

func (s UserService) launchdPath() string {
	return filepath.Join(s.Home, "Library", "LaunchAgents", UserServiceLabel+".plist")
}

// LogPath is where the LaunchAgent sends cilockd's output.
func (s UserService) LogPath() string {
	return filepath.Join(s.Home, "Library", "Logs", "cilockd.log")
}

func xmlText(v string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(v))
	return b.String()
}

func renderUserPlist(exe, log string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- cilockd for this user: ` + userServiceMarker + `, removed by "cilock daemon uninstall". -->
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + UserServiceLabel + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + xmlText(exe) + `</string>
		<string>-d</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>StandardOutPath</key>
	<string>` + xmlText(log) + `</string>
	<key>StandardErrorPath</key>
	<string>` + xmlText(log) + `</string>
</dict>
</plist>
`
}

// domain is the LaunchAgent's launchd domain and service target.
func (s UserService) domain() (string, string) {
	d := "gui/" + strconv.Itoa(s.UID)
	return d, d + "/" + UserServiceLabel
}

// loadedFrom is the plist launchd loaded the label from in this user's gui
// domain, read from `launchctl print`; "" when launchd answers that it has no
// such service. Any other answer is an error: a job whose source cannot be
// read is never stopped or replaced.
func (s UserService) loadedFrom(ops ServiceOps) (string, error) {
	_, target := s.domain()
	out, err := ops.Output(launchctl, "print", target)
	if err != nil {
		if code, ok := exitCode(err); ok && code == launchdNoSuchService {
			return "", nil
		}
		return "", fmt.Errorf("cilock daemon: cannot ask launchd about %s, so nothing is changed: %w", target, err)
	}
	for _, line := range strings.Split(out, "\n") {
		if p, ok := strings.CutPrefix(strings.TrimSpace(line), "path = "); ok {
			return p, nil
		}
	}
	return "", fmt.Errorf("cilock daemon: launchd has %s loaded but does not say from which plist, so nothing is changed", target)
}

// launchdEnabled reads whether launchd lists the label as disabled in this
// user's gui domain (`launchctl disable`), which keeps a loaded job loaded
// but stops it at the next login. launchctl print-disabled spells disabled
// "=> disabled" (macOS 13 and later) or "=> true" (earlier); a label it does
// not list is enabled.
func (s UserService) launchdEnabled(ops ServiceOps, st *UserServiceStatus) error {
	domain, target := s.domain()
	out, err := ops.Output(launchctl, "print-disabled", domain)
	if err != nil {
		return fmt.Errorf("cilock daemon: cannot ask launchd whether %s is disabled: %w", target, err)
	}
	for _, line := range strings.Split(out, "\n") {
		v, ok := strings.CutPrefix(strings.TrimSpace(line), `"`+UserServiceLabel+`" =>`)
		if !ok {
			continue
		}
		if v = strings.TrimSpace(v); v == "disabled" || v == "true" {
			st.Disabled, st.DisabledHow, st.Enable = true, strings.TrimSpace(line), launchctl+" enable "+target
		}
	}
	return nil
}

// notOurJob refuses when launchd has the label loaded from any plist but the
// one install writes: an administrator's /Library/LaunchAgents job of the same
// label is theirs.
func (s UserService) notOurJob(verb, from string) error {
	if from == "" || from == s.Path() {
		return nil
	}
	return fmt.Errorf("cilock daemon %s: launchd runs %s from %s, not %s, so it is left alone", verb, UserServiceLabel, from, s.Path())
}

// launchdInstall writes the plist and loads it, replacing a loaded job only
// when launchd loaded it from this same path. A plist this install created
// is removed again when the load fails, so a failed install does not start
// the daemon at the next login.
func (s UserService) launchdInstall(ops ServiceOps, content []byte) error {
	from, err := s.loadedFrom(ops)
	if err != nil {
		return err
	}
	if err := s.notOurJob("install", from); err != nil {
		return err
	}
	oerr := s.ours("install")
	if oerr != nil && !errors.Is(oerr, ErrUserServiceNotInstalled) {
		return oerr
	}
	created := oerr != nil
	// The new plist is in place before a loaded job is stopped, so a write
	// that fails leaves the running daemon running.
	if err := os.MkdirAll(filepath.Dir(s.LogPath()), 0o700); err != nil {
		return err
	}
	if err := writeReplacing(s.Path(), content); err != nil {
		return err
	}
	domain, target := s.domain()
	if from != "" {
		if err := ops.Run(launchctl, "bootout", target); err != nil {
			return fmt.Errorf("cilock daemon install: cannot stop the loaded %s: %w", UserServiceLabel, err)
		}
	}
	// launchd can refuse a bootstrap for a moment after the bootout of the
	// same label (error 5), so it is asked again before giving up.
	for attempt := 1; ; attempt++ {
		err = ops.Run(launchctl, "bootstrap", domain, s.Path())
		if err == nil || attempt == 3 {
			break
		}
		time.Sleep(time.Second)
	}
	if err != nil && created {
		_ = os.Remove(s.Path())
		return fmt.Errorf("cilock daemon install: launchd did not load %s, so it is removed again: %w", s.Path(), err)
	}
	return err
}

// launchdUninstall stops the job and removes the plist. The plist goes only
// once launchd no longer has the job: after a bootout that succeeded, or when
// launchd answered that it has none. A job loaded from this path whose plist
// is already gone is still stopped.
func (s UserService) launchdUninstall(ops ServiceOps) error {
	from, err := s.loadedFrom(ops)
	if err != nil {
		return err
	}
	if err := s.notOurJob("uninstall", from); err != nil {
		return err
	}
	oerr := s.ours("uninstall")
	plistGone := errors.Is(oerr, ErrUserServiceNotInstalled)
	if oerr != nil && !(plistGone && from != "") {
		return oerr
	}
	if from != "" {
		_, target := s.domain()
		if err := ops.Run(launchctl, "bootout", target); err != nil {
			return fmt.Errorf("cilock daemon uninstall: cilockd is still loaded, so %s is kept: %w", s.Path(), err)
		}
	}
	if plistGone {
		return nil
	}
	return os.Remove(s.Path())
}
