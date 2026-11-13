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

package policy

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestParseByteSize(t *testing.T) {
	cases := []struct {
		in   string
		want uint64
		ok   bool
	}{
		{"1073741824", 1 << 30, true},
		{"512m", 512 << 20, true},
		{"2G", 2 << 30, true},
		{" 64k ", 64 << 10, true},
		{"", 0, false},
		{"0", 0, false},
		{"0g", 0, false},
		{"-5", 0, false},
		{"1.5g", 0, false},
		{"lots", 0, false},
		{"99999999999999999999g", 0, false},
		{"18014398509481984g", 0, false}, // overflows uint64
	}
	for _, tc := range cases {
		got, ok := parseByteSize(tc.in)
		require.Equal(t, tc.ok, ok, tc.in)
		require.Equal(t, tc.want, got, tc.in)
	}
}

func TestRegoGrowthBudgetEnvOverride(t *testing.T) {
	t.Run("default", func(t *testing.T) {
		t.Setenv(RegoMemoryBudgetEnv, "")
		require.Equal(t, regoMemoryBudget, regoGrowthBudget())
	})
	t.Run("valid override wins", func(t *testing.T) {
		t.Setenv(RegoMemoryBudgetEnv, "3g")
		require.Equal(t, uint64(3<<30), regoGrowthBudget())
	})
	t.Run("an invalid value keeps the guard on at the default", func(t *testing.T) {
		for _, bad := range []string{"0", "off", "-1", "1.5g"} {
			t.Setenv(RegoMemoryBudgetEnv, bad)
			require.Equal(t, regoMemoryBudget, regoGrowthBudget(), bad)
		}
	})
}

// The override reaches the watchdog: a heap bomb is refused under a small
// budget set through the environment, with the package default untouched.
func TestRegoMemoryBudgetEnvReachesTheWatchdog(t *testing.T) {
	prevEval, prevProbe := regoEvalTimeout, regoProbeTimeout
	regoEvalTimeout, regoProbeTimeout = 2*time.Minute, 2*time.Minute
	t.Cleanup(func() { regoEvalTimeout, regoProbeTimeout = prevEval, prevProbe })
	t.Setenv(RegoMemoryBudgetEnv, "16m")
	requireEveryEntryPointRefusesAHeapBomb(t)
}
