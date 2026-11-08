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

// jade:ring local

package commandrun

import (
	"runtime"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/stretchr/testify/require"
)

// The darwin backend cannot feed materials; every other backend can. The
// material attestor reads this to decide between trace and walk.
func TestTraceObservesInputsByPlatform(t *testing.T) {
	var cov attestation.TraceInputCoverage = New(WithTracing(true))
	require.Equal(t, runtime.GOOS != "darwin", cov.TraceObservesInputs())
}
