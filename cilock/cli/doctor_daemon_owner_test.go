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

//go:build linux || darwin

// jade:ring local

package cli

import (
	"context"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
)

// doctor's daemon-reachable row finds a cilockd that serves only its owner-only
// socket: the default start opens no port, so the port alone would say nothing
// answers.
func TestDoctorFindsADaemonOnTheOwnerSocket(t *testing.T) {
	startOwner(t)
	rows := daemonRows(daemonChecks(context.Background(), cilockd.ListenAddr))
	c := rows[checkNameDaemonReachable]
	if c.Status != doctorPass || !strings.Contains(c.Detail, "owner-only socket") {
		t.Fatalf("daemon-reachable %+v, want a pass on the owner-only socket", c)
	}
}
