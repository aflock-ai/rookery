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

//go:build linux

package runnersock

import (
	"context"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// Codex on #15216: the call log's hashing is bounded by size and by the
// handler's deadline, so a large or sparse descriptor cannot hold a slot.
func TestCallLogDigestsAreBounded(t *testing.T) {
	l := &CallLog{}
	small, err := os.CreateTemp(t.TempDir(), "small")
	require.NoError(t, err)
	_, err = small.WriteString("abc")
	require.NoError(t, err)
	sparse, err := os.CreateTemp(t.TempDir(), "sparse")
	require.NoError(t, err)
	require.NoError(t, sparse.Truncate(digestCap+1))
	got := l.digests(context.Background(), []*os.File{small, sparse})
	require.Equal(t, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", got[0])
	require.Equal(t, "", got[1], "over the cap is not hashed")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.Equal(t, []string{""}, l.digests(ctx, []*os.File{small}), "a cancelled handler hashes nothing")
}
