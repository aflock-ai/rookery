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
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/cilock/internal/auth"
	platformconfig "github.com/aflock-ai/rookery/cilock/internal/config"
)

// deviceInit is DevicePushgateInit, a var so a test plays the platform.
var deviceInit = auth.DevicePushgateInit

// initSetupRequest is the `pushgate-setup` open body the person approves
// (docs/design/planned/pushgate-first-run.md): the policy bytes as read once,
// and the bundle with the agent item naming the key this run will be
// enrolled with. It carries no assignment state: the platform reads that from
// the edge when the person opens the page, never from this machine.
func initSetupRequest(s initSetup, agentKeySHA256 string) (json.RawMessage, error) {
	grants := setupBundle(s)
	named := false
	for i := range grants {
		if grants[i].Kind == initGrantAgent {
			grants[i].AgentKeySHA256 = agentKeySHA256
			named = true
		}
	}
	if !named {
		return nil, fmt.Errorf("the setup bundle has no agent item to name a key on")
	}
	payloadType, err := resolvePolicyPayloadType(false, policy.PolicyPredicate, s.PolicySource)
	if err != nil {
		return nil, err
	}
	return json.Marshal(initSetupBody{
		Subject: initSetupSubject{PayloadType: payloadType, Source: string(s.PolicySource)},
		Params:  initSetupParams{Version: "v1", Grants: grants},
	})
}

// initSetupBody is the `pushgate-setup` open body. Typed, so the field names
// are one spelling and the platform's strict decoding is the only reader.
type initSetupBody struct {
	Subject initSetupSubject `json:"subject"`
	Params  initSetupParams  `json:"params"`
}

type initSetupSubject struct {
	PayloadType string `json:"payload_type"`
	Source      string `json:"source"`
}

type initSetupParams struct {
	Version string      `json:"version"`
	Grants  []initGrant `json:"grants"`
}

// initPrompt is what init prints while it waits: where to approve, and what
// the approval does, one line per item, so the person is told before the page.
func initPrompt(s initSetup, w io.Writer) auth.DevicePrompt {
	return func(userCode, uri, complete string) {
		var b strings.Builder
		fmt.Fprintf(&b, "Approve this setup with one passkey. Open %s on any device and enter the code:\n\n    %s\n\nOr open %s\n\n", uri, userCode, complete)
		b.WriteString("The page shows exactly this, and nothing happens until a person approves it:\n")
		for _, g := range setupBundle(s) {
			fmt.Fprintf(&b, "    %s\n", initGrantLine(g))
		}
		b.WriteString("This command cannot approve it. It waits here and stores the agent's credential on this machine when you do.\n")
		_, _ = io.WriteString(w, b.String())
	}
}

// runPushgateInitOpen is init without --plan: ask the platform for the one
// approval, wait for it, and activate the credential it delivers.
func runPushgateInitOpen(cmd *cobra.Command, o *pushgateInitOpts, s initSetup) error {
	url := o.platformURL
	if url == "" {
		url = platformconfig.DefaultPlatformURL
	}
	if err := platformconfig.RequireSecurePlatformURL(url); err != nil {
		return err
	}
	tenant, approver, err := bindEnrollIdentity(cmd, url, o.tenant, o.approver, true)
	if err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	res, err := deviceInit(cmd.Context(), url, auth.PushgateInitParams{
		Repo: strings.TrimPrefix(s.Repo, "github.com/"), TTL: s.TTL, Tenant: tenant, Approver: approver,
		SetupRequest: func(digest string) (json.RawMessage, error) { return initSetupRequest(s, digest) },
	}, initPrompt(s, out))
	if err != nil {
		return err
	}
	activated, err := pinAndActivate(url, *res.Cred)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "Approved. Agent principal for %s\n  tenant: %s\n  agent:  %s\n  spiffe: %s\n",
		auth.NormalizeURL(url), res.Cred.TenantID, res.Cred.AgentID, activated.SPIFFEID)
	writeEnrollApprover(out, res)
	if !res.Cred.ExpiresAt.IsZero() {
		_, _ = fmt.Fprintf(out, "  expires: %s (%s from now; not extendable)\n",
			res.Cred.ExpiresAt.Local().Format("2006-01-02 15:04 MST"), time.Until(res.Cred.ExpiresAt).Round(time.Minute))
	}
	_, _ = io.WriteString(out, enrolledSignerLine)
	return nil
}
