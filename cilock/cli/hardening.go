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
	"fmt"
	"strings"

	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/attestation/policy"
)

// The cilock CLI is the embedder opt-in for the #6266 policy-verification
// hardening (see attestation/policy/hardening.go): the library defaults stay
// warn-first (zero value), and the CLI turns enforcement ON for every command
// at startup (#6454). The R3_181 vacuous-match and R3_184
// certConstraint-ignored classes are exactly what an attacker uses against a
// gate policy, so a gate CLI must reject them by default.
//
// There is no downgrade. --policy-hardening=warn and
// CILOCK_POLICY_HARDENING=warn turned the checks into warnings from #6463
// (2026-07-07) until 2026-11-30; the daemon, the MCP tools and Judge never had
// that mode. "warn" is still accepted, so a pipeline that carries it gets one
// warning and the same enforced verification instead of a usage error, and it
// is never honoured (design CLI-10). A policy the checks refuse has to be
// fixed and signed again. Note this is distinct from `cilock run --hardening`,
// which selects the runtime tracing profile (eBPF/fanotify), not policy
// verification.
const (
	policyHardeningFlag    = "policy-hardening"
	policyHardeningEnv     = "CILOCK_POLICY_HARDENING"
	policyHardeningEnforce = "enforce"
	// policyHardeningWarn is the retired downgrade: accepted, warned about,
	// and enforced.
	policyHardeningWarn = "warn"
)

// applyPolicyHardening installs the process-wide policy-hardening options:
// the enforced set, for every mode it accepts. Called once from the root
// PersistentPreRunE, before any command logic runs. An unknown mode fails
// closed.
func applyPolicyHardening(mode string) error {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case policyHardeningEnforce:
	case policyHardeningWarn:
		log.Warnf("--%s=%s (%s=%s) is retired and was not applied: policy-verification hardening is enforced. Fix and re-sign a policy it refuses, and remove the setting.",
			policyHardeningFlag, policyHardeningWarn, policyHardeningEnv, policyHardeningWarn)
	default:
		return fmt.Errorf("invalid --%s value %q (valid: %q; also settable via %s)",
			policyHardeningFlag, mode, policyHardeningEnforce, policyHardeningEnv)
	}
	policy.SetHardening(policy.EnforcedHardening())
	return nil
}
