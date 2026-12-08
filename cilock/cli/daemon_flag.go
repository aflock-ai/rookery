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
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/pflag"
)

// daemonFlag is the one spelling of the serve role (cilock-d.md §3.1).
const daemonFlag = "-d"

// errDaemonUsage is §3.1's refusal for `cilock -d <anything but its flags>`.
// Reading `cilock -d run ...` as either a start or a run would be the worst of
// both, so it is neither. It points only at a command every build has: the
// `cilock daemon` group is hidden unless CILOCK_EXPERIMENTAL_DAEMON=1, so
// naming it sent people to "unknown command" (cilock-d-ux.md F2).
var errDaemonUsage = errors.New("-d runs the signing service and takes no subcommand; `cilock doctor` reports whether it is running")

// IsDaemonInvocation reports whether args (os.Args[1:]) select the serve role.
// Only the exact first token counts (§3.2 step 2): not argv[0], not the
// environment, not the uid, and not a "-d" anywhere later, so
// `cilock run -d <dir>` can never reach the serve role.
func IsDaemonInvocation(args []string) bool {
	return len(args) > 0 && args[0] == daemonFlag
}

// RunDaemon runs `cilock -d <rest>` and returns the process exit code. It is
// dispatched from main() before Cobra, so none of the CLI's update check,
// telemetry, or session store runs in the serve role (§3.2).
func RunDaemon(ctx context.Context, rest []string, stderr io.Writer) int {
	opts, err := parseServeArgs(rest)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "cilock -d: %v\n", err)
		return exitUsage
	}
	if err := ServeRole(ctx, opts, stderr); err != nil {
		_, _ = fmt.Fprintf(stderr, "cilock -d: %v\n", err)
		return 1
	}
	return 0
}

// parseServeArgs accepts only `cilock -d`'s own flags. Any positional token,
// unknown flag, malformed value or help request is §3.1's refusal: there is no
// usage text to print, because the role has no subcommands to list.
func parseServeArgs(rest []string) (ServeOptions, error) {
	var opts ServeOptions
	fs := pflag.NewFlagSet("cilock -d", pflag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&opts.Listen, "listen", "", "serve MCP on this loopback ip:port instead of the owner-only socket")
	fs.BoolVar(&opts.User, "user", false, "serve the owner-only socket, as a flagless start does; refuses --listen")
	if err := fs.Parse(rest); err != nil {
		return ServeOptions{}, fmt.Errorf("%w (%v)", errDaemonUsage, err)
	}
	if fs.NArg() > 0 {
		return ServeOptions{}, fmt.Errorf("%w (got %q)", errDaemonUsage, strings.Join(fs.Args(), " "))
	}
	return opts, nil
}
