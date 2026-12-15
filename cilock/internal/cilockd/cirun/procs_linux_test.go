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

package cirun

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestProcTableSeesThisProcessOnLinux(t *testing.T) { requireSelfInProcTable(t) }

// A command name can hold spaces and parentheses; the fields after it are
// read from its last ')'.
func TestParseStatReadsPastTheCommandName(t *testing.T) {
	p, ok := parseStat([]byte("4242 (a) 7 (b) S 11 22 33 0 -1 4194560 0 0"))
	require.True(t, ok)
	require.Equal(t, proc{ppid: 11, pgid: 22, sid: 33}, p)
	for _, bad := range []string{"", "4242 (a S 11 22 33", "4242 (a) S 11 22", "4242 (a) S x 22 33", "4242 (a) S 11 22 -"} {
		_, ok := parseStat([]byte(bad))
		require.False(t, ok, "%q parsed", bad)
	}
}
