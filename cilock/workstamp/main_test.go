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

package workstamp

import (
	"context"
	"os"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/testhome"
)

// hookEnv makes the test binary act as a prepare-commit-msg hook that stamps
// "Work: ENG-7", so TestRealCommitThroughTheHook drives a real git commit.
const hookEnv = "WORKSTAMP_TEST_AS_HOOK"

func TestMain(m *testing.M) {
	if os.Getenv(hookEnv) == "1" && len(os.Args) > 1 {
		if err := Stamp(context.Background(), os.Args[1], []Trailer{{Key: KeyWork, Value: "ENG-7"}}, Message{}); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(testhome.Main(m))
}
