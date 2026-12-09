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

import (
	"fmt"
	"net/netip"
)

// notReflected are IPv4 blocks netip does not class as private or local but
// that no reflector on the internet can see a packet come from: "this
// network" (RFC 791), carrier-NAT shared space (RFC 6598), benchmarking
// (RFC 2544) and reserved (RFC 1112).
var notReflected = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("240.0.0.0/4"),
}

// PublicEndpoint parses an IP:port a reflector could have answered: a global
// unicast address that is not private, loopback, link-local (the instance
// metadata address among them), multicast, unspecified or in notReflected,
// with a port other than 0, written canonically. A name is refused: an
// endpoint is what a reflector saw. The platform's issuer applies the same
// rule before it signs one (judge-api/pkg/computegrant.PublicEndpoint); a
// node applies it before it punches and an agent before it dials, so neither
// can be aimed inside a network.
func PublicEndpoint(s string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("%q is not an IP:port", s)
	}
	a := ap.Addr()
	if a.Zone() != "" || a.Is4In6() || ap.String() != s {
		return netip.AddrPort{}, fmt.Errorf("%q is not written as a plain, canonical IP:port", s)
	}
	if !a.IsGlobalUnicast() || a.IsPrivate() || ap.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("%s is not a public endpoint", ap)
	}
	for _, p := range notReflected {
		if p.Contains(a) {
			return netip.AddrPort{}, fmt.Errorf("%s is not a public endpoint", ap)
		}
	}
	return ap, nil
}
