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
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/cirun"
)

// commandEnvVar carries variables for the wrapped command only, as a JSON
// object of strings. cilockd's runner sets it for a ci_run request's env
// (#25802); one constant names it on both sides.
const commandEnvVar = cirun.CommandEnvVariable

// takeCommandEnv reads commandEnvVar and removes it from cilock's own
// environment before any attestor runs, so neither its values nor its effect
// (an XDG_CONFIG_HOME redirecting git, say) reach the signer, the git
// attestor or the environment attestation: only commandrun's child gets them.
// A value that is not a JSON object of settable variables, or one given with
// no command to receive it, is an error rather than ignored.
func takeCommandEnv(hasCommand bool) (map[string]string, error) {
	raw, ok := os.LookupEnv(commandEnvVar)
	if !ok {
		return nil, nil
	}
	if err := os.Unsetenv(commandEnvVar); err != nil {
		return nil, fmt.Errorf("%s: %w", commandEnvVar, err)
	}
	if !hasCommand {
		return nil, fmt.Errorf("%s is set but there is no command to give it to", commandEnvVar)
	}
	var env map[string]string
	if err := json.Unmarshal([]byte(raw), &env); err != nil || env == nil {
		return nil, fmt.Errorf("%s is not a JSON object of string values", commandEnvVar)
	}
	for n, v := range env {
		if n == "" || strings.ContainsAny(n, "=\x00") || strings.ContainsRune(v, 0) {
			return nil, fmt.Errorf("%s names a variable %q that cannot be set", commandEnvVar, n)
		}
	}
	return env, nil
}
