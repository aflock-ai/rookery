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

package commandrun

import (
	"encoding/json"
	"os"
	"os/user"
	"strings"
	"testing"
	"time"
)

// The real read of this host: the kernel facts are there, and neither the
// hostname nor the user running the test is anywhere in the block.
func TestHostContextReadsThisLinuxHostWithoutNamingIt(t *testing.T) {
	h := collectHost(osHostSource())
	if h.Kernel == nil || h.Kernel.Sysname != "Linux" || h.Kernel.Release == "" || h.Kernel.Machine == "" {
		t.Fatalf("kernel = %+v, unreadable %v", h.Kernel, h.Unreadable)
	}
	if h.Kernel.CmdlineOtherParams == nil {
		t.Errorf("/proc/cmdline was not read: %v", h.Unreadable)
	}
	if h.CPU == nil || h.CPU.Affinity < 1 {
		t.Errorf("cpu = %+v", h.CPU)
	}
	if h.Process == nil || h.Process.CapEffective == nil {
		t.Errorf("process = %+v, unreadable %v", h.Process, h.Unreadable)
	}
	b, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	if name, err := os.Hostname(); err == nil && len(name) > 3 && strings.Contains(string(b), name) {
		t.Errorf("host block carries the hostname %q: %s", name, b)
	}
	if u, err := user.Current(); err == nil && len(u.Username) > 3 && strings.Contains(string(b), `"`+u.Username) {
		t.Errorf("host block carries the username %q: %s", u.Username, b)
	}
	t.Logf("%s", b)

	// The cost the doc says must be under the noise of attach (~0.5 s).
	const n = 200
	start := time.Now()
	for range n {
		collectHost(osHostSource())
	}
	t.Logf("collectHost: %v per run", time.Since(start)/n)
}
