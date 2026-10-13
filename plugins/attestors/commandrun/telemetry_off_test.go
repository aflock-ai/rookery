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

package commandrun

import (
	"os"
	"testing"
)

// Tests here start cilock as a child process. On a remote mint the worker's
// default store holds the lane's cilock session, a child that finds it sends
// usage telemetry to analytics.testifysec.com, and the egress guard (#12318)
// fails the package for it. Every TestMain turns telemetry off before any
// test runs; children inherit it.
func disableTelemetryForTests() {
	_ = os.Setenv("CILOCK_NO_TELEMETRY", "1")
}

func TestMainDisablesTelemetry(t *testing.T) {
	if os.Getenv("CILOCK_NO_TELEMETRY") != "1" {
		t.Fatal("TestMain did not set CILOCK_NO_TELEMETRY=1; a child cilock could send telemetry")
	}
}
