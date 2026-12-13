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
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/aflock-ai/rookery/attestation"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/aflock-ai/rookery/cilock/internal/workspacelink"
	"github.com/aflock-ai/rookery/cilock/internal/workspaceremote"
)

// reflectorPort is the platform's STUN reflector port, on the platform's own
// host (C6E-D7; the stun stack, d4aa0de1739).
const reflectorPort = "3478"

const (
	flagRemote             = "remote"
	experimentalComputeEnv = "CILOCK_EXPERIMENTAL_COMPUTE"
)

// addRemoteFlag registers --remote on `cilock run` alone (attest has no
// remote mode), and only under CILOCK_EXPERIMENTAL_COMPUTE=1 while Pushgate
// compute is experimental (C6E-D10).
func addRemoteFlag(cmd *cobra.Command, o *options.RunOptions) {
	if os.Getenv(experimentalComputeEnv) != "1" {
		return
	}
	cmd.Flags().StringVar(&o.Remote, flagRemote, "",
		"Run --step on this Pushgate compute workspace (its id) at HEAD instead of a local command: the workspace "+
			"maps the step to argv from .cilock/flake.nix and streams its output back; the collection records the "+
			"run and the node's toolchain. Asks as the enrolled agent, else your `cilock login`; needs a clean "+
			"tree; takes no command.")
}

// checkRemoteArgs refuses a --remote run the command line cannot describe:
// an explicitly empty --remote (a CI variable that expanded to nothing must
// not fall through to a local run), a workspace that is not an id, a wrapped
// command (the workspace maps the step to argv itself, pushgate-compute.md
// 4.6), no legal --step, or an offline run (a remote run asks the platform
// for a grant, which --offline promises not to do).
func checkRemoteArgs(o *options.RunOptions, changed, offline bool, args []string) error {
	if o.Remote == "" {
		if changed {
			return usageError{errors.New("--remote was given an empty workspace id; nothing runs locally in its place")}
		}
		return nil
	}
	if offline {
		return usageError{errors.New("--remote needs the platform for its grant; it cannot run --offline")}
	}
	if _, err := uuid.Parse(o.Remote); err != nil {
		return usageError{fmt.Errorf("--remote %q is not a workspace id", o.Remote)}
	}
	if len(args) > 0 {
		return usageError{errors.New("--remote takes no command: the workspace maps --step to argv from .cilock/flake.nix at HEAD")}
	}
	if !workspacelink.ValidStep(o.StepName) {
		return usageError{fmt.Errorf("--remote needs --step naming a step of .cilock/flake.nix, got %q", o.StepName)}
	}
	return nil
}

// refuseRemoteOutputAttestors refuses a --remote run with an attestor that
// reads the step's outputs (the post-product ones: sbom, sarif, test results
// and the like). The step ran on the workspace, so such an attestor would
// read this machine's stale copy and sign it beside the remote result.
func refuseRemoteOutputAttestors(ro options.RunOptions, attestors []attestation.Attestor) error {
	if ro.Remote == "" {
		return nil
	}
	for _, a := range attestors {
		if a.RunType() == attestation.PostProductRunType {
			return usageError{fmt.Errorf("--remote cannot record %s: it reads the step's outputs, which stay on the workspace", a.Name())}
		}
	}
	return nil
}

// newRemoteAttestor is the workspace-remote attestor for a --remote run.
// Who asks for the grant follows the rule of every agent path: an enrolled
// agent for this platform asks with a compute bearer minted from its refresh
// credential (judge c6d.md C6D-D9), a pending one is refused, and only with
// neither does the person's own `cilock login` ask. The step's output streams
// to stdout, or to stderr under --json.
func newRemoteAttestor(ro options.RunOptions) (*workspaceremote.Attestor, error) {
	origin, bearer, tenantID, err := remoteAsker(ro.PlatformURL)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("platform URL %q has no host", origin)
	}
	refl, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(u.Hostname(), reflectorPort))
	if err != nil {
		return nil, fmt.Errorf("resolving the platform's reflector: %w", err)
	}
	dir := ro.WorkingDir
	if dir == "" {
		if dir, err = os.Getwd(); err != nil {
			return nil, err
		}
	}
	var logs io.Writer = os.Stdout
	if ro.OutputJSON() {
		logs = os.Stderr
	}
	return workspaceremote.NewAttestor(
		workspaceremote.Config{PlatformURL: origin, Bearer: bearer, TenantID: tenantID, Reflector: refl, Notices: os.Stderr},
		workspaceremote.NodeTarget{Step: ro.StepName, RepoDir: dir, Tenant: tenantID, Workspace: ro.Remote},
		logs, ro.IgnoreCommandExitCode), nil
}

// remoteAsker is the platform origin, the credential that asks for the grant,
// and the tenant it asks in.
func remoteAsker(platformURLFlag string) (string, workspaceremote.Bearer, string, error) {
	platformURL := resolvePolicyPlatformURL(platformURLFlag)
	agent, err := selectPublishAgent(platformURL)
	if err != nil {
		return "", nil, "", err
	}
	if agent == nil {
		sess, err := resolvePolicySession(platformURLFlag)
		if err != nil {
			return "", nil, "", err
		}
		return strings.TrimRight(sess.platformURL, "/"), workspaceremote.LoginBearer(sess.cred.Token), sess.cred.TenantID, nil
	}
	if agent.RefreshCredential == "" {
		return "", nil, "", fmt.Errorf("the agent enrolled for %s holds no refresh credential (a device-key or workload agent), and only a refresh credential can ask for a compute grant today", auth.NormalizeURL(platformURL))
	}
	// The refresh credential crosses the wire at the compute-token door.
	if err := config.RequireSecurePlatformURL(platformURL); err != nil {
		return "", nil, "", err
	}
	origin := strings.TrimRight(platformURL, "/")
	return origin, &workspaceremote.ComputeBearer{PlatformURL: origin, TenantID: agent.TenantID, AgentID: agent.AgentID,
		RefreshCredential: agent.RefreshCredential}, agent.TenantID, nil
}

// refuseRemoteInLaunch refuses --remote inside a launched box: the box adds
// its own launch receipt as a subject of the collection, and a remote step
// did not run in that box, so the receipt would vouch for an execution it
// never observed (C6E-D8).
func refuseRemoteInLaunch(inLaunch bool) error {
	if inLaunch {
		return usageError{errors.New("--remote cannot run inside a launched box: the box would name its own launch receipt for a step that ran on the workspace")}
	}
	return nil
}

// preflightRunArgs is what `cilock run` checks before anything else: file
// capabilities dropped unless tracing, flags after the dash warned about,
// and a --remote run the command line can describe.
func preflightRunArgs(cmd *cobra.Command, o *options.RunOptions, args []string) error {
	if err := dropFileCapsUnlessTraced(o.Tracing); err != nil {
		return err
	}
	warnCilockFlagsAfterDash(cmd, args)
	if err := checkRemoteArgs(o, cmd.Flags().Changed(flagRemote), runIsOffline(cmd, o), args); err != nil {
		return err
	}
	return refuseRetiredSwitches()
}
