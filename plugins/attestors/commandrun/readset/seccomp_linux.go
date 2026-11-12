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

package readset

import (
	"errors"
	"os/exec"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/seccompnotify"
)

// SeccompNotify records with seccomp user notification. It is entry-only, has
// a check-then-use race and sees no exit values or exec binding, so its trust
// class is cache-key and never security.
type SeccompNotify struct {
	s *seccompnotify.Session
}

var _ Recorder = (*SeccompNotify)(nil)

func (*SeccompNotify) Name() string { return RecorderSeccompNotify }

func (*SeccompNotify) Available() (bool, string) { return seccompnotify.Available() }

// Start starts c under the recorder. A host that cannot install the filter
// (a container runtime's own listener, an old kernel) returns an error that
// satisfies errors.Is(err, ErrUnavailable).
func (r *SeccompNotify) Start(c *exec.Cmd) error {
	s, err := seccompnotify.Start(c)
	if errors.Is(err, seccompnotify.ErrUnsupported) {
		return errors.Join(ErrUnavailable, err)
	}
	if err != nil {
		return err
	}
	r.s = s
	return nil
}

func (r *SeccompNotify) Wait() (ReadSet, error) {
	if r.s == nil {
		return ReadSet{}, errors.New("readset: Wait before a successful Start")
	}
	err := r.s.Wait()
	evs := r.s.Events()
	obs := make([]Observation, len(evs))
	for i, e := range evs {
		obs[i] = Observation{Kind: e.Kind, Syscall: e.Syscall, Path: e.Path, Write: e.Write}
	}
	return Build(RecorderSeccompNotify, TrustCacheKey, obs, r.s.Gaps()), err
}
