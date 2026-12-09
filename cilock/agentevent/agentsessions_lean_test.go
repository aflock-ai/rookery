// jade:ring local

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

package agentevent

import (
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"testing"
)

// The hand-written half of the model-generated test: it realizes the cases of
// agentsessions_leangen_test.go (formal/agent-sessions) as real leaves and
// heads and runs them through the real functions.

var leanOn, leanOff = true, false

// leanLeaves realizes the model's leaf digests as leaves, one hash per digest.
func leanLeaves(ds []uint64) []Hash {
	out := make([]Hash, len(ds))
	for i, d := range ds {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], d)
		out[i] = sha256.Sum256(b[:])
	}
	return out
}

// requireBothVerdicts guards against a vacuous run: a realization that broke
// every case would pass every refusal.
func requireBothVerdicts(t *testing.T, accepted, refused int) {
	t.Helper()
	if accepted == 0 || refused == 0 {
		t.Fatalf("the generated cases gave %d accepted and %d refused; both must occur", accepted, refused)
	}
}

func TestLeanContextWindow(t *testing.T) {
	log := leanLeaves(leanLog)
	accepted, refused := 0, 0
	for _, c := range leanContextCases {
		prev, cur := HeadOf(leanLeaves(c.prev)), HeadOf(leanLeaves(c.cur))
		if prev.Size != uint64(len(c.prev)) || cur.Size != uint64(len(c.cur)) {
			t.Fatalf("%s: a head was not realized at its size", c.name)
		}
		t.Run(c.name, func(t *testing.T) {
			from, to, ok := ContextRange(log, prev, cur)
			if ok != c.ctxOK {
				t.Fatalf("ContextRange ok=%v, the model says %v", ok, c.ctxOK)
			}
			if !ok {
				return
			}
			if from != uint64(len(c.prev)) || to != uint64(len(c.cur)) || !slices.Equal(leanLog[from:to], c.ctx) {
				t.Fatalf("context [%d, %d) %v, the model says [%d, %d) %v", from, to, leanLog[from:to], len(c.prev), len(c.cur), c.ctx)
			}
		})
		if c.ctxOK {
			accepted++
		} else {
			refused++
		}
	}
	requireBothVerdicts(t, accepted, refused)
}

func TestLeanTreeConsistency(t *testing.T) {
	accepted, refused := 0, 0
	for _, c := range leanContextCases {
		t.Run(c.name, func(t *testing.T) {
			prev, cur := leanLeaves(c.prev), leanLeaves(c.cur)
			var proof []Hash
			if len(prev) <= len(cur) {
				var err error
				if proof, err = ConsistencyProof(cur, len(prev)); err != nil {
					t.Fatal(err)
				}
			}
			err := VerifyConsistency(HeadOf(prev), HeadOf(cur), proof)
			if (err == nil) != c.extends {
				t.Fatalf("VerifyConsistency: %v; the model says extends=%v", err, c.extends)
			}
		})
		if c.extends {
			accepted++
		} else {
			refused++
		}
	}
	requireBothVerdicts(t, accepted, refused)
}

func TestLeanUploadGating(t *testing.T) {
	log := leanLeaves(leanLog)
	accepted, refused := 0, 0
	for _, c := range leanUploadCases {
		t.Run(c.name, func(t *testing.T) {
			prev, cur := HeadOf(log[:c.prev]), HeadOf(log[:c.cur])
			if got := UploadSegment(c.tenant, c.repo, prev, cur); got != c.upload {
				t.Fatalf("UploadSegment = %v, the model says %v", got, c.upload)
			}
			if !c.upload {
				return
			}
			from, to, ok := ContextRange(log, prev, cur)
			if !ok || from != c.prev || to != c.cur || !slices.Equal(leanLog[from:to], c.segment) {
				t.Fatalf("segment %v (ok=%v), the model says %v", leanLog[from:to], ok, c.segment)
			}
		})
		if c.upload {
			accepted++
		} else {
			refused++
		}
	}
	requireBothVerdicts(t, accepted, refused)
}
