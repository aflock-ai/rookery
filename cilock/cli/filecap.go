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

package cli

import (
	"errors"
	"os"

	"github.com/aflock-ai/rookery/attestation/filecap"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun"
)

// cmdRun is the run command's name, as argv and the help table spell it.
const cmdRun = "run"

// errFileCapEnv marks a refusal of the environment, a usage error (64).
var errFileCapEnv = errors.New("refused environment")

type fileCapEnvError struct{ err error }

func (e fileCapEnvError) Error() string { return e.err.Error() }
func (e fileCapEnvError) Is(t error) bool {
	return t == errFileCapEnv //nolint:errorlint // sentinel identity
}

// EnforceFileCaps is the first thing cilock's main does
// (docs/design/planned/cilock-file-capabilities.md 2.2). When cilock was
// exec'd from Linux file capabilities it drops every capability and runs
// itself again with the same argv and environment (filecap.DropAndReexec),
// unless argv is a traced cilock run; then it refuses the knobs that change
// what the tracer loads and checks that no thread holds a capability
// effective, keeping the permitted set for the tracer's setup. A setuid start is
// refused. Off Linux, or without file capabilities, it does nothing.
func EnforceFileCaps(argv []string) error {
	if err := filecap.Init(); err != nil {
		return err
	}
	if !filecap.Active() {
		return nil
	}
	if !isTracedRunArgv(argv) {
		return filecap.DropAndReexec(argv, os.Environ())
	}
	if err := commandrun.FileCapEnvError(os.LookupEnv); err != nil {
		return fileCapEnvError{err}
	}
	return filecap.Park()
}

// FileCapExitCode is EnforceFileCaps's exit code for err: 64 for refused
// environment, 70 for any other refusal (the documented table).
func FileCapExitCode(err error) int {
	if errors.Is(err, errFileCapEnv) {
		return 64
	}
	return 70
}

// isTracedRunArgv reports a traced cilock run by its exact shape: run as the
// first argument and --trace, --trace=true or -r before "--". Anything else
// (a global flag before run, a combined short flag, a config file that turns
// tracing on, the git-remote-pushgate name) is not one, so a misreading costs
// the eBPF trace, never a capability. A -r that is another flag's value reads
// as traced; cilock run drops again once its flags are parsed
// (dropFileCapsUnlessTraced).
func isTracedRunArgv(argv []string) bool {
	if len(argv) < 2 || IsPushgateTransportInvocation(argv[0]) || argv[1] != cmdRun {
		return false
	}
	for _, a := range argv[2:] {
		switch a {
		case "--":
			return false
		case "--trace", "--trace=true", "-r":
			return true
		}
	}
	return false
}

// dropFileCapsUnlessTraced is cilock run's second look, after Cobra parsed
// its flags: an untraced run holds nothing, so it runs itself again without
// them. The new process has no capabilities, so it is not Active and runs
// the same argv untraced.
func dropFileCapsUnlessTraced(tracing bool) error {
	if tracing {
		return nil
	}
	return filecap.DropAndReexec(os.Args, os.Environ())
}
