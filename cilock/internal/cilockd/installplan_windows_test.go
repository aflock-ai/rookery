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

package cilockd

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// Every descriptor in the plan parses on Windows once the daemon SID is
// substituted, and its DACL comes out protected. Without the substitution it
// must not parse: that is what makes a forgotten substitution fail closed.
// The SID is LocalService's, a stand-in that exists on every host.
func TestWindowsInstallPlanDescriptorsParse(t *testing.T) {
	const stand = "S-1-5-19"
	for _, s := range WindowsInstallPlan() {
		if s.SDDL == "" {
			continue
		}
		sd, err := windows.SecurityDescriptorFromString(strings.ReplaceAll(s.SDDL, DaemonSIDPlaceholder, stand))
		if err != nil {
			t.Errorf("%s: %q does not parse: %v", s.Path, s.SDDL, err)
			continue
		}
		ctl, _, err := sd.Control()
		if err != nil || ctl&windows.SE_DACL_PROTECTED == 0 {
			t.Errorf("%s: DACL not protected (control %#x, err %v)", s.Path, ctl, err)
		}
		if strings.Contains(s.SDDL, DaemonSIDPlaceholder) {
			if _, err := windows.SecurityDescriptorFromString(s.SDDL); err == nil {
				t.Errorf("%s: descriptor with the placeholder unreplaced parsed", s.Path)
			}
		}
	}
}
