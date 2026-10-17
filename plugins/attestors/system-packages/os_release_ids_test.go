// jade:ring local

// Copyright 2026 The Rookery Contributors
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

package systempackages

import (
	"os"
	"path/filepath"
	"testing"
)

// The os-release lines below are the ID / ID_LIKE pairs these distributions
// ship in /etc/os-release. Each is an RPM system and must get the RPM backend;
// the Debian fallback runs dpkg-query and fails there.
func TestRPMDistrosSelectTheRPMBackend(t *testing.T) {
	cases := map[string]string{
		"AlmaLinux 9":           "ID=\"almalinux\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.4\"\n",
		"Oracle Linux 9":        "ID=\"ol\"\nID_LIKE=\"fedora\"\nVERSION_ID=\"9.4\"\n",
		"SLES 15":               "ID=\"sles\"\nID_LIKE=\"suse\"\nVERSION_ID=\"15.6\"\n",
		"SLES for SAP 12 SP2":   "ID=\"sles_sap\"\nVERSION_ID=\"12.2.0.1\"\n",
		"openSUSE Leap 15":      "ID=\"opensuse-leap\"\nID_LIKE=\"suse opensuse\"\nVERSION_ID=\"15.6\"\n",
		"openSUSE Tumbleweed":   "ID=\"opensuse-tumbleweed\"\nID_LIKE=\"opensuse suse\"\nVERSION_ID=\"20241015\"\n",
		"Rocky Linux 9":         "ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.4\"\n",
		"CentOS Stream 9":       "ID=\"centos\"\nID_LIKE=\"rhel fedora\"\nVERSION_ID=\"9\"\n",
		"RHEL 9":                "ID=\"rhel\"\nID_LIKE=\"fedora\"\nVERSION_ID=\"9.4\"\n",
		"Fedora 40":             "ID=fedora\nVERSION_ID=40\n",
		"unlisted RHEL rebuild": "ID=\"navy\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.4\"\n",
	}
	for name, osRelease := range cases {
		t.Run(name, func(t *testing.T) {
			a := newSystemPackagesAttestorWithPath(writeOSRelease(t, osRelease))
			if _, ok := a.backend.(*RPMBackend); !ok {
				t.Fatalf("got %T, want *RPMBackend", a.backend)
			}
		})
	}
}

// ID_LIKE must not drag a Debian-family distro onto RPM, and a distro whose
// ID and ID_LIKE are both unknown keeps the documented Debian fallback.
func TestNonRPMDistrosKeepTheDebianBackend(t *testing.T) {
	cases := map[string]string{
		"Ubuntu 24.04": "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\n",
		"Linux Mint":   "ID=linuxmint\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"22\"\n",
		"Debian 12":    "ID=debian\nVERSION_ID=\"12\"\n",
	}
	for name, osRelease := range cases {
		t.Run(name, func(t *testing.T) {
			a := newSystemPackagesAttestorWithPath(writeOSRelease(t, osRelease))
			if _, ok := a.backend.(*DebianBackend); !ok {
				t.Fatalf("got %T, want *DebianBackend", a.backend)
			}
		})
	}
}

func writeOSRelease(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "os-release")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
