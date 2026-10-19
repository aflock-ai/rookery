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

// Package nodeegress is the per-launch CONNECT proxy of egress profile v2
// (docs/design/planned/alps2-egress-profile.md §2.3). It serves the listener
// PID 1 bound inside the agent's network namespace and dials out from the
// host's. For every tunnel, in this order: the request must be CONNECT to a
// canonical host:port; that pair must be on the allowlist, exactly, before
// any DNS; the client's first TLS record must be one ClientHello without ECH
// whose single server_name equals the CONNECT host; the name is then
// resolved and only public addresses survive (publicAddr); the proxy dials
// an address it checked, with no second lookup. A name that fails any step
// is never resolved, and no step records or logs it: refusals keep a reason
// code and a count (ED5).
package nodeegress

import (
	"context"
	"net"
	"net/netip"
	"slices"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

// Resolver is the subset of *net.Resolver the proxy uses.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// DialFunc is (*net.Dialer).DialContext.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// dialPublic resolves an allowlisted name whose SNI already matched and
// dials the first public address that answers. It dials that address, never
// the name, so nothing re-resolves between the check and the connect, and a
// name whose DNS answers only with internal addresses is refused rather than
// dialed. Its refusal is a reason code; the caller counts it.
func dialPublic(ctx context.Context, r Resolver, dial DialFunc, ep nodeevidence.Endpoint) (net.Conn, string) {
	addrs, err := r.LookupNetIP(ctx, "ip", ep.Host)
	if err != nil {
		return nil, nodeevidence.RefusedResolveFailed
	}
	addrs = slices.DeleteFunc(addrs, func(a netip.Addr) bool { return !publicAddr(a) })
	if len(addrs) == 0 {
		return nil, nodeevidence.RefusedResolvedDenied
	}
	for _, a := range addrs {
		c, err := dial(ctx, "tcp", netip.AddrPortFrom(a.Unmap(), uint16(ep.Port)).String()) //nolint:gosec // ParseAllowlist bounds the port to 1-65535
		if err == nil {
			return c, ""
		}
	}
	return nil, nodeevidence.RefusedUpstreamFailed
}

// deniedPrefixes are every special-purpose range an allowlisted name must not
// resolve into: the host's own and private networks, the cloud metadata
// address (169.254.169.254), carrier NAT, documentation and benchmark nets,
// multicast and reserved space, and the IPv6 transition prefixes that embed
// an IPv4 address the proxy cannot vouch for (6to4, Teredo, local NAT64).
// The well-known NAT64 prefix is not here: its embedded address is checked.
var deniedPrefixes = func() []netip.Prefix {
	in := []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16",
		"fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
	}
	out := make([]netip.Prefix, 0, len(in))
	for _, s := range in {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// publicAddr reports whether the proxy may dial a: a global unicast address
// outside every denied range, after unmapping ::ffff:a.b.c.d and the
// well-known NAT64 prefix so the IPv4 address underneath is the one judged.
// The answer is yes only for an address shown public, never for one not
// shown private.
func publicAddr(a netip.Addr) bool {
	if !a.IsValid() || a.Zone() != "" {
		return false
	}
	a = a.Unmap()
	if nat64.Contains(a) {
		b := a.As16()
		a = netip.AddrFrom4([4]byte(b[12:]))
	}
	for _, p := range deniedPrefixes {
		if p.Contains(a) {
			return false
		}
	}
	return a.IsGlobalUnicast()
}
