// Copyright 2026 The Witness Contributors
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

package options

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/aflock-ai/rookery/attestation/demokey"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// PushgateDemoFlag is the hidden `cilock run` flag for the Pushgate try
// sandbox. One flag replaces the six a demo run otherwise needs, each of
// which works around a default that is right for real use and wrong here.
const PushgateDemoFlag = "pushgate-demo"

// pushgateDemoAttestors are recorded in addition to anything -a names. The
// environment attestor is deliberately not among them: it records variables.
var pushgateDemoAttestors = []string{"git", "alps-evidence", "cred-leak"}

// AddPushgateDemoFlag registers the hidden flag. Only `cilock run` takes it:
// attest shares RunOptions but would ignore it. It is not for real use, so it
// stays out of --help; using it prints what it did.
//
// It is CLI-only. Hidden flags stay out of the MCP surface (mcp_surface.json,
// held by TestPushgateDemoIsNotAnMCPArgument), and a demo run must never be
// handed to a cilock daemon: it signs in-process with the public demo key and
// uploads only to the sandbox URL. Today no client path sends `cilock run` to
// a daemon (the daemon is only the `cilock -d` serve role, dispatched before
// Cobra), so there is nothing to skip. When a run-through-daemon path lands,
// it must keep a --pushgate-demo run in-process.
func (ro *RunOptions) AddPushgateDemoFlag(cmd *cobra.Command) {
	cmd.Flags().StringVar(&ro.PushgateDemo, PushgateDemoFlag, "",
		"Pushgate try sandbox URL: sign with the public demo key and upload there (demo only)")
	_ = cmd.Flags().MarkHidden(PushgateDemoFlag)
}

// ApplyPushgateDemo turns `--pushgate-demo <sandbox-url>` into the settings it
// stands for. It runs before ResolvePlatformDefaults, so what it sets counts as
// explicitly given:
//
//   - signs with the public demo key (attestation/demokey); -k and every other
//     --signer-* flag are refused, since the demo is the only identity here
//   - no platform: no hosted Fulcio, TSA or Archivista, no session lookup,
//     and no CI job OIDC token, even on a runner that can mint one
//   - uploads the signed collection to <sandbox-url>/upload (Archivista's API)
//   - records git, alps-evidence and cred-leak beside command-run, material
//     and product; -a adds to that set instead of replacing it
//   - sends no detached inventories unless --material-manifest or
//     --upload-inventories is passed with it
//   - scans the whole tree; findings are cred-leak/v0.2, which carry no part
//     of a secret and no digest of one (#14387), so any scan is safe to upload
//
// It prints one line saying so. It returns a cleanup func that removes the
// key file it wrote; call it when the run ends.
func (ro *RunOptions) ApplyPushgateDemo(cmd *cobra.Command, stderr io.Writer) (func(), error) {
	noop := func() {}
	if ro.PushgateDemo == "" {
		return noop, nil
	}
	// canonicalEndpoint refuses anything but an absolute http(s) URL with no
	// user info, query or fragment; the URL as given (less a trailing slash) is
	// the one used, so the notice shows what the operator typed.
	sandbox := strings.TrimRight(strings.TrimSpace(ro.PushgateDemo), "/")
	if _, err := canonicalEndpoint(sandbox); err != nil {
		return noop, fmt.Errorf("--%s needs the sandbox URL, like https://try.pushgate.dev/<sandbox id> (%w)", PushgateDemoFlag, err)
	}
	if clash := pushgateDemoClashes(cmd); len(clash) > 0 {
		return noop, fmt.Errorf("--%s sets the signer, the upload and the platform itself; drop %s", PushgateDemoFlag, strings.Join(clash, ", "))
	}
	dir, err := os.MkdirTemp("", "cilock-pushgate-demo-")
	if err != nil {
		return noop, fmt.Errorf("--%s: %w", PushgateDemoFlag, err)
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	keyPath := filepath.Join(dir, "demo.key")
	if err := os.WriteFile(keyPath, []byte(demokey.PrivatePEM), 0o600); err != nil {
		cleanup()
		return noop, fmt.Errorf("--%s: %w", PushgateDemoFlag, err)
	}
	on := strconv.FormatBool(true)
	sets := [][2]string{
		{"signer-file-key-path", keyPath},
		{"offline", on},
		{"enable-archivista", on},
		{"archivista-server", sandbox},
		// --archivista-oidc defaults on whenever the runner can mint a job token,
		// which would fetch the CI workflow's identity and send it to the
		// sandbox as the upload bearer. The sandbox takes none.
		{"archivista-oidc", strconv.FormatBool(false)},
		{"attestations", strings.Join(ro.pushgateDemoAttestors(cmd), ",")},
		{"attestor-cred-leak-scope", "tree"},
	}
	// The sandbox takes one collection per run, so unless the operator asked for
	// inventories (the try page's trace command passes both flags), the demo
	// keeps the pre-sidecar representation instead of defaulting to companions.
	for _, name := range []string{"material-manifest", "upload-inventories"} {
		if f := cmd.Flags().Lookup(name); f != nil && !f.Changed {
			sets = append(sets, [2]string{name, strconv.FormatBool(false)})
		}
	}
	for _, kv := range sets {
		if cmd.Flags().Lookup(kv[0]) == nil {
			continue // an attestor this binary was built without
		}
		if err := cmd.Flags().Set(kv[0], kv[1]); err != nil {
			cleanup()
			return noop, fmt.Errorf("--%s: setting --%s: %w", PushgateDemoFlag, kv[0], err)
		}
	}
	_ = os.Setenv("CILOCK_SKIP_VERSION_CHECK", on)
	_, _ = fmt.Fprintf(stderr, "pushgate demo: signed with the public demo key; this proves nothing about who ran it. Uploading to %s\n", sandbox)
	return cleanup, nil
}

// pushgateDemoClashes names the flags the operator gave that the demo sets
// itself: a signer, a platform, a timestamp server or an upload destination.
func pushgateDemoClashes(cmd *cobra.Command) []string {
	var clash []string
	cmd.Flags().Visit(func(f *pflag.Flag) {
		n := f.Name
		owned := n == "platform-url" || n == "offline" || n == "timestamp-servers" || n == "enable-archivista"
		for _, prefix := range []string{"signer-", "archivista-", "archivist-"} {
			owned = owned || strings.HasPrefix(n, prefix)
		}
		if owned {
			clash = append(clash, "--"+n)
		}
	})
	return clash
}

// pushgateDemoAttestors is the demo's set plus anything -a named.
func (ro *RunOptions) pushgateDemoAttestors(cmd *cobra.Command) []string {
	attestors := append([]string{}, pushgateDemoAttestors...)
	if !cmd.Flags().Changed("attestations") {
		return attestors
	}
	for _, a := range ro.Attestations {
		if !slices.Contains(attestors, a) {
			attestors = append(attestors, a)
		}
	}
	return attestors
}
