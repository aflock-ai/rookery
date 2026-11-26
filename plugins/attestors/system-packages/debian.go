// Copyright 2025 The Witness Contributors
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
	"bufio"
	"os/exec"
	"path/filepath"
	"strings"
)

type DebianBackend struct {
	osReleaseFile string
	execCommand   func(name string, arg ...string) *exec.Cmd
	adminDir      string // pinned dpkg admin directory ("" = dpkg-query's default)
}

// UseDatabase pins dpkg-query to the admin directory holding the status file at path.
func (b *DebianBackend) UseDatabase(path string) {
	b.adminDir = ""
	if path != "" {
		b.adminDir = filepath.Dir(path)
	}
}

func NewDebianBackend(osReleaseFile string) Backend {
	return &DebianBackend{
		osReleaseFile: osReleaseFile,
		execCommand:   exec.Command,
	}
}

func (b *DebianBackend) SetExecCommand(cmd func(name string, arg ...string) *exec.Cmd) {
	b.execCommand = cmd
}

// DatabasePaths: dpkg's status file (dpkg-query's default admindir).
func (b *DebianBackend) DatabasePaths() []string { return []string{"/var/lib/dpkg/status"} }

// ParseDatabase reads dpkg's status file: one stanza per package, installed when the Status field's last word is
// "installed" (the status that ${db:Status-Abbrev}'s second character abbreviates).
func (b *DebianBackend) ParseDatabase(status []byte) ([]Package, error) {
	var out []Package
	var name, version, state string
	flush := func() {
		if name != "" && version != "" && state == "installed" {
			out = append(out, Package{Name: name, Version: version})
		}
		name, version, state = "", "", ""
	}
	sc := bufio.NewScanner(strings.NewReader(string(status)))
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			flush()
		case strings.HasPrefix(line, "Package: "):
			name = strings.TrimSpace(strings.TrimPrefix(line, "Package: "))
		case strings.HasPrefix(line, "Version: "):
			version = strings.TrimSpace(strings.TrimPrefix(line, "Version: "))
		case strings.HasPrefix(line, "Status: "):
			f := strings.Fields(strings.TrimPrefix(line, "Status: "))
			if len(f) == 3 {
				state = f[2]
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err // a partial parse must never bind
	}
	flush()
	return out, nil
}

func (b *DebianBackend) DetermineOSInfo() (string, string, string, error) {
	return determineDistribution(b.osReleaseFile)
}

func (b *DebianBackend) GatherPackages() ([]Package, error) {
	// Security: use absolute path to dpkg-query to prevent PATH manipulation
	// attacks where a malicious binary could be executed instead of the real
	// package manager.
	// ${db:Status-Abbrev}: dpkg-query -W also lists packages removed with their config files kept ("rc") and
	// half-installed ones; the second character is the status, "i" installed (the first is the wanted state: "hi"
	// is a held, installed package).
	args := []string{"-W", "-f", "${db:Status-Abbrev}\t${Package}\t${Version}\n"}
	if b.adminDir != "" {
		args = append([]string{"--admindir=" + b.adminDir}, args...)
	}
	cmd := b.execCommand("/usr/bin/dpkg-query", args...)
	output, err := cmd.Output()
	if err != nil {
		return nil, err
	}

	var packages []Package
	scanner := bufio.NewScanner(strings.NewReader(string(output)))
	for scanner.Scan() {
		line := scanner.Text()
		parts := strings.Split(line, "\t")
		if len(parts) == 3 && len(parts[0]) >= 2 && parts[0][1] == 'i' {
			packages = append(packages, Package{
				Name:    parts[1],
				Version: parts[2],
			})
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, err
	}

	return packages, nil
}
