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

package cilockd

import "testing"

// status names the address clients reach the daemon on: the loopback URL by
// default, and the owner socket when that is what the daemon serves.
func TestStatusNamesTheListenerItServes(t *testing.T) {
	if got := (Config{}).listenerURL(); got != "http://"+ListenAddr+mcpPath {
		t.Fatalf("default listener %q", got)
	}
	if got := (Config{Listener: "unix:/run/user/1000/cilockd/mcp.sock"}).listenerURL(); got != "unix:/run/user/1000/cilockd/mcp.sock" {
		t.Fatalf("owner-socket listener %q", got)
	}
}
