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

	"github.com/aflock-ai/rookery/attestation"
)

type RPMBackend struct {
	osReleaseFile string
	execCommand   func(name string, arg ...string) *exec.Cmd
	dbPath        string // pinned rpm database directory ("" = rpm's configured %_dbpath)
}

// UseDatabase pins rpm to the database directory holding the file at path.
func (r *RPMBackend) UseDatabase(path string) {
	r.dbPath = ""
	if path != "" {
		r.dbPath = filepath.Dir(path)
	}
}

func NewRPMBackend(osReleaseFile string) Backend {
	return &RPMBackend{
		osReleaseFile: osReleaseFile,
		execCommand:   exec.Command,
	}
}

// DatabasePaths: none. The rpm database (sqlite, with committed pages possibly still in its write-ahead log, or
// Berkeley DB) is not parsed here, so no digest can be shown to support the list: it is recorded unbound.
func (r *RPMBackend) DatabasePaths() []string { return nil }

// ParseDatabase: never called (DatabasePaths is empty).
func (r *RPMBackend) ParseDatabase([]byte) ([]Package, error) { return nil, nil }

func (r *RPMBackend) DetermineOSInfo() (string, string, string, error) {
	return determineDistribution(r.osReleaseFile)
}

func (r *RPMBackend) GatherPackages() ([]Package, error) {
	// Security: use absolute path to rpm binary to prevent PATH manipulation
	// attacks where a malicious "rpm" binary in the PATH could be executed
	// instead of the system package manager.
	args := []string{"-qa", "--qf", "%{NAME}\t%{VERSION}\n"}
	if r.dbPath != "" {
		args = append([]string{"--dbpath=" + r.dbPath}, args...)
	}
	cmd := r.execCommand("/usr/bin/rpm", args...)
	output, err := cmd.Output()
	if err != nil {
		return nil, err
	}

	var packages []Package
	scanner := bufio.NewScanner(strings.NewReader(string(output)))
	for scanner.Scan() {
		line := scanner.Text()
		parts := strings.Split(line, "\t")
		if len(parts) == 2 {
			packages = append(packages, Package{
				Name:    parts[0],
				Version: parts[1],
			})
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, err
	}

	return packages, nil
}

// SetExecCommand allows setting a custom exec.Command function for testing
func (r *RPMBackend) SetExecCommand(cmd func(name string, arg ...string) *exec.Cmd) {
	r.execCommand = cmd
}

// RunType returns the run type for the RPM backend
func (r *RPMBackend) RunType() attestation.RunType {
	return RunType
}
