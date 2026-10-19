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

package nodeegress

import (
	"os"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/testhome"
)

// TestMain isolates the cilock credential store for this package's tests
// (testhome, #11258). The tests reach only loopback listeners and fakes.
func TestMain(m *testing.M) {
	os.Exit(testhome.Main(m))
}
