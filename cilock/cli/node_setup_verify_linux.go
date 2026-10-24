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

//go:build linux

package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/nodeenroll"
	"github.com/aflock-ai/rookery/cilock/internal/nodesetup"
	"github.com/aflock-ai/rookery/cilock/internal/nodestatus"
)

// nodeVerify is what verifyNode reads with, so a test can stand in for the
// TPM, the self-read and the exchange.
type nodeVerify struct {
	stateDir, device string
	open             func(string) (nodestatus.TPM, func(), error)
	read             nodestatus.SelfRead
	exchange         func(string, auth.AgentCredential) (auth.AgentSigningIdentity, error)
	rejected         func(error) bool
	now              func() time.Time
}

// verifyNode is setup's Verifier (node-approval-device-flow.md section 8a):
// the registration self-read node status makes, signed inside this TPM by
// the node key node.json names, then a credential exchange of the principal
// in the node's own store. node.json only says what to ask; every read that
// fails is an error, never "not approved".
func verifyNode(ctx context.Context, d nodesetup.Defaults) (nodesetup.NodeState, error) {
	return nodeVerify{stateDir: defaultNodeStateDir, device: "/dev/tpmrm0", open: openDeviceTPM,
		read: nodestatus.NewSelfRead(d.Platform.Value), exchange: auth.ExchangeAgentCredential,
		rejected: auth.IsAgentCredentialRejected, now: time.Now}.state(ctx, d)
}

func (v nodeVerify) state(ctx context.Context, d nodesetup.Defaults) (nodesetup.NodeState, error) {
	var st nodesetup.NodeState
	tpm, closeTPM, err := v.open(v.device)
	if err != nil {
		return st, fmt.Errorf("opening %s to sign the registration self-read: %w", v.device, err)
	}
	defer closeTPM()
	ask := nodestatus.PlatformAsk{PlatformURL: d.Platform.Value, TPM: tpm, Read: v.read}
	// One node.json snapshot answers both what is recorded and what is asked.
	facts := nodestatus.TPMFactsAsking(v.device, tpm, nil, v.stateDir, func(s *nodeenroll.State, key nodestatus.Fact) nodestatus.Fact {
		if s == nil || s.RegistrationGitoid == "" || s.TenantID != d.Tenant.Value {
			return nodestatus.Fact{ID: nodestatus.IDPlatform} // nothing recorded here to ask about
		}
		return nodestatus.PlatformFact(ctx, ask, s, key)
	})
	reg, platform := factByID(facts, nodestatus.IDRegistration), factByID(facts, nodestatus.IDPlatform)
	switch reg.State {
	case nodestatus.StateAbsent, nodestatus.StateIncomplete:
		return st, nil
	case nodestatus.StateRecorded:
	default:
		return st, fmt.Errorf("reading %s: %s", filepath.Join(v.stateDir, "node.json"), reg.Why)
	}
	if evidence(reg, "tenant") != d.Tenant.Value {
		return st, nil
	}
	st.Recorded, st.Gitoid = true, evidence(reg, "gitoid")
	if platform.State == nodestatus.StateUnknown || platform.State == "" {
		return st, fmt.Errorf("the registration self-read: %s", platform.Why)
	}
	st.Registration = platform.State
	if st.Registration != nodestatus.StateLive {
		return st, nil
	}
	err = v.principal(&st, d)
	return st, err
}

// principal fills st from the node's own store: exactly one principal for
// this platform and tenant, unexpired, that the platform accepts in an
// exchange. Absent, expired or refused is "not live"; a store or exchange
// that cannot be read is an error.
func (v nodeVerify) principal(st *nodesetup.NodeState, d nodesetup.Defaults) error {
	p := filepath.Join(v.stateDir, "agent", "agent-credentials.json")
	b, err := os.ReadFile(p) // #nosec G304 -- the node's own store under its fixed state directory
	if errors.Is(err, fs.ErrNotExist) {
		st.PrincipalWhy = "no principal in the node's store"
		return nil
	} else if err != nil {
		return fmt.Errorf("reading %s: %w", p, err)
	}
	agents, err := auth.ParseAgentStore(b)
	if err != nil {
		return fmt.Errorf("reading %s: %w", p, err)
	}
	var mine []auth.AgentCredential
	for _, a := range agents {
		if a.TenantID == d.Tenant.Value && strings.TrimRight(a.PlatformURL, "/") == strings.TrimRight(d.Platform.Value, "/") {
			mine = append(mine, a)
		}
	}
	switch {
	case len(mine) != 1:
		st.PrincipalWhy = fmt.Sprintf("the node's store holds %d principals for this tenant, not one", len(mine))
		return nil
	case mine[0].ExpiresAt.IsZero() || !v.now().Before(mine[0].ExpiresAt):
		st.PrincipalID, st.PrincipalWhy = mine[0].AgentID, "it has expired or states no expiry"
		return nil
	}
	st.PrincipalID = mine[0].AgentID
	if _, err := v.exchange(d.Platform.Value, mine[0]); err != nil {
		if v.rejected(err) {
			st.PrincipalWhy = "the platform refused it in a credential exchange"
			return nil
		}
		return fmt.Errorf("exchanging the node's agent principal %s: %w", mine[0].AgentID, err)
	}
	st.PrincipalLive = true
	return nil
}

func factByID(facts []nodestatus.Fact, id string) nodestatus.Fact {
	for _, f := range facts {
		if f.ID == id {
			return f
		}
	}
	return nodestatus.Fact{ID: id}
}

func evidence(f nodestatus.Fact, key string) string {
	for _, it := range f.Evidence {
		if it.Key == key {
			return it.Value
		}
	}
	return ""
}
