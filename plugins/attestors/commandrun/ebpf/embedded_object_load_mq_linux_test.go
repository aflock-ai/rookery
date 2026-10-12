// jade:ring merge-queue
// Copyright 2026 The Rookery Contributors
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

package ebpf

import (
	"os"
	"testing"

	cebpf "github.com/cilium/ebpf"
)

// requirePrivilegedEnv turns every capability skip in this package into a
// failure: set it on the runner that is meant to cover the privileged tests
// (#12507), so a runner that quietly lost CAP_BPF is visible as red, not as a
// wall of skips. Read with os.Getenv like every CILOCK_* switch in this
// package (openat_consumer.go): the Viper-only rule
// (.claude/rules/judge-api-configuration.md, forbidigo in
// judge-api/.golangci.yml) governs judge-api; the public rookery subtree
// carries no Viper.
const requirePrivilegedEnv = "CILOCK_EBPF_REQUIRE_PRIVILEGED"

// skipOrFailUnprivileged is the one place the package decides between a skip
// and a failure for a load this runner cannot perform.
func skipOrFailUnprivileged(t *testing.T, reason string) {
	t.Helper()
	if os.Getenv(requirePrivilegedEnv) != "" {
		t.Fatalf("%s is set and this runner cannot load BPF: %s", requirePrivilegedEnv, reason)
	}
	t.Skip(reason)
}

// TestEmbeddedObjectLoadsThroughTheVerifier hands the committed object to the
// kernel. The capability probe runs first: a runner without CAP_BPF or
// CAP_SYS_ADMIN skips (or fails under CILOCK_EBPF_REQUIRE_PRIVILEGED) and says
// which mask it saw. With the capabilities present, EACCES and EPERM are the
// verifier's rejection and FAIL; only a CO-RE mismatch with this kernel's BTF
// or a kernel lacking a feature is a skip (#12542 review: the errno alone was
// a fail-open skip). The parse half is local (embedded_object_linux_test.go).
func TestEmbeddedObjectLoadsThroughTheVerifier(t *testing.T) {
	hasCaps, capEff := bpfLoadCapabilities()
	if !hasCaps {
		skipOrFailUnprivileged(t, "runner lacks CAP_SYS_ADMIN and CAP_BPF+CAP_PERFMON ("+capEff+")")
	}
	spec := embeddedObjectSpec(t)
	coll, err := cebpf.NewCollection(spec)
	fail, skipReason := embeddedLoadVerdict(err, hasCaps)
	switch {
	case fail:
		t.Fatalf("verifier rejected the embedded object (%s): %s", capEff, verboseErr(err))
	case skipReason != "":
		skipOrFailUnprivileged(t, skipReason)
	}
	coll.Close()
	t.Logf("verifier accepted %d programs (%s)", len(spec.Programs), capEff)
}
