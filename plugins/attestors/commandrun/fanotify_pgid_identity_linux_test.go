// jade:ring local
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
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"golang.org/x/sys/unix"
)

// #15879: the fanotify gate ties a pgid match to the build by the leader's
// pidfd, or, where pidfd_open is missing (Rocky 8's 4.18), by cilock's
// ptrace tracer. A real ptrace build with fanotify must keep its fanotify
// products either way: every close-write of the build is admitted, and none
// is left in the fanotify-pgid-leader-unbound count. Each writer outlives its
// close-write by a second: this is about live closers. A closer that exits
// before the handler reads its event fails getpgid and is foreign under
// ptrace, as on main (#15845 decides exited closers, with eBPF only).
func TestPtraceBuildKeepsItsFanotifyProductsWhateverTheLeaderIdentity(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	if err := fanotifyProbe(t.TempDir()); err != nil {
		t.Skipf("fanotify permission events are unavailable here (%v)", err)
	}
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "ptrace")
	t.Setenv(EnvVarFanotify, "1")

	ws := t.TempDir()
	actx, err := attestation.NewContext("pgid-identity", []attestation.Attestor{},
		attestation.WithContext(context.Background()),
		attestation.WithWorkingDir(ws),
		attestation.WithHashes(defaultHashes()),
		attestation.WithCachePatternOptions(attestation.CachePatternOptions{DisableDefaults: true, DisableSystemQuery: true}),
	)
	if err != nil {
		t.Fatal(err)
	}
	// A child of the leader writes one product, the leader another.
	rc := New(WithCommand([]string{"/bin/sh", "-c", "/bin/sh -c 'echo child > child.out; sleep 1'; echo leader > leader.out; sleep 1"}),
		WithTracing(true), WithSilent(true))
	if err := rc.Attest(actx); err != nil {
		t.Fatalf("attest: %v", err)
	}
	if rc.fanotifyOutcome.State != fanotifyActive {
		t.Fatalf("fanotify was not active (%s); this run proves nothing", rc.fanotifyOutcome.Reason)
	}
	t.Logf("pidfd_open available: %v; fanotify close-write products: %d; pgid-leader-unbound: %d",
		pidfdOpenAvailable(), len(rc.fanotifyProductDigests), rc.fanotifyPgidLeaderUnbound)
	for _, name := range []string{"child.out", "leader.out"} {
		p := filepath.Join(ws, name)
		_, digested := rc.fanotifyProductDigests[p]
		if !digested && !rc.fanotifyUnresolvedProducts[p] {
			t.Errorf("%s, written by the build, is not a fanotify product", name)
		}
	}
	if rc.fanotifyPgidLeaderUnbound != 0 {
		t.Errorf("%d of the build's own fanotify events were left unproven (fanotify-pgid-leader-unbound)", rc.fanotifyPgidLeaderUnbound)
	}
}

func pidfdOpenAvailable() bool {
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		return false
	}
	_ = unix.Close(fd)
	return true
}
