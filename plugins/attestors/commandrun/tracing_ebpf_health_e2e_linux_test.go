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

package commandrun

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
)

// TestEBPF_E2E_CollectorStopUnderBuildFailsAttest drives the real collector
// (CAP_BPF + CAP_PERFMON, skipped otherwise). The events ring is flushed while
// the tracee is still running and before the tracer asked for a drain, which
// is how a collector that stopped under the build presents to the reader.
// Attest must return ErrCollectorUnhealthy although the tracee exits 0 and
// command-exit errors are ignored: neither of those says the build was
// observed.
func TestEBPF_E2E_CollectorStopUnderBuildFailsAttest(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)

	// Pre-open the consumer the way preStartTracingSetup would, so the test
	// holds a handle to flush; preStartTracingSetup keeps an already-open
	// consumer (tracing_linux.go, "already open (test re-entry)").
	consumer, err := openEBPFConsumer()
	if err != nil {
		t.Skipf("open eBPF consumer: %v", err)
	}
	if err := consumer.BootstrapRoot(); err != nil {
		_ = consumer.Close()
		t.Fatalf("bootstrap root: %v", err)
	}
	if err := consumer.EnableFilter(); err != nil {
		_ = consumer.Close()
		t.Fatalf("enable filter: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	actx, err := attestation.NewContext("ebpf-health-e2e",
		[]attestation.Attestor{},
		attestation.WithContext(ctx),
		attestation.WithWorkingDir(t.TempDir()),
		attestation.WithHashes(defaultHashes()),
	)
	if err != nil {
		t.Fatalf("ctx: %v", err)
	}
	argv := []string{"/bin/sh", "-c", "sleep 1; exit 0"}
	makeTraceeWorkspaceAccessible(argv[0])
	rc := New(
		WithCommand(argv),
		WithTracing(true),
		WithSilent(true),
		WithIgnoreExitCode(true),
	)
	rc.ebpfConsumer = consumer

	// Stop the collector under the build: a flush nobody asked for makes
	// the reader's next Read return the drain sentinel early.
	go func() {
		time.Sleep(300 * time.Millisecond)
		_ = consumer.Flush()
	}()

	err = rc.Attest(actx)
	if !errors.Is(err, ErrCollectorUnhealthy) {
		t.Fatalf("Attest returned %v; want ErrCollectorUnhealthy although the tracee exited 0 with exit codes ignored", err)
	}
	if rc.ExitCode != 0 {
		t.Errorf("tracee exit code %d recorded, want 0 (the health failure must not masquerade as a command failure)", rc.ExitCode)
	}
}
