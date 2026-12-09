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

package workspacelink

import "testing"

// The same vectors as judge-api/pkg/computegrant's
// TestPublicEndpointRefusesWhatNoReflectorSaw: the issuer and the node must
// agree on what may be punched toward.
func TestPublicEndpointRefusesWhatNoReflectorSaw(t *testing.T) {
	for _, ok := range []string{"198.28.156.20:58461", "3.88.1.2:1", "[2600:1f18:4a3::7]:65535"} {
		if _, err := PublicEndpoint(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"", "198.28.156.20", "198.28.156.20:0", "198.28.156.20:65536", "198.28.156.20:080", "host:443",
		"10.0.0.5:443", "172.16.0.1:443", "192.168.1.1:443", "127.0.0.1:443", "169.254.169.254:80",
		"100.64.0.1:443", "0.1.2.3:443", "198.18.0.1:443", "240.0.0.1:443", "255.255.255.255:443",
		"224.0.0.1:443", "0.0.0.0:443", "[::1]:443", "[fe80::1%eth0]:443", "[fe80::1]:443",
		"[fd00:ec2::254]:80", "[::ffff:198.28.156.20]:443", "[ff02::1]:443", "[::]:443", " 198.28.156.20:1",
	} {
		if _, err := PublicEndpoint(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
