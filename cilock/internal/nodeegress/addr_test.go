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
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/stretchr/testify/require"
)

func TestPublicAddr(t *testing.T) {
	for _, s := range []string{"93.184.216.34", "2606:2800:220:1::1", "::ffff:93.184.216.34", "64:ff9b::5db8:d822"} {
		require.True(t, publicAddr(netip.MustParseAddr(s)), s)
	}
	for _, s := range []string{
		"0.0.0.0", "127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "100.64.0.1", "169.254.169.254",
		"224.0.0.1", "255.255.255.255", "198.18.0.1", "192.0.2.1", "::", "::1", "fe80::1", "fd00::1", "ff02::1",
		"::ffff:10.0.0.1", "::ffff:169.254.169.254", "64:ff9b::a00:1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::1",
		"2002:a00:1::1", "2001:0::1", "2001:db8::1", "fe80::1%eth0", "::a00:1",
	} {
		require.False(t, publicAddr(netip.MustParseAddr(s)), s)
	}
	require.False(t, publicAddr(netip.Addr{}))
}

type fixedResolver struct {
	addrs []netip.Addr
	err   error
}

func (r fixedResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return r.addrs, r.err
}

func TestDialPublicDialsOnlyACheckedAddress(t *testing.T) {
	ep := nodeevidence.Endpoint{Host: "api.anthropic.com", Port: 443}
	var dialed []string
	dial := func(_ context.Context, _, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		if addr == "[2606:2800:220:1::1]:443" {
			return nil, errors.New("unreachable")
		}
		a, b := net.Pipe()
		_ = b.Close()
		return a, nil
	}
	ip := netip.MustParseAddr
	cases := []struct {
		res    fixedResolver
		reason string
		dialed []string
	}{
		{fixedResolver{err: errors.New("SERVFAIL")}, nodeevidence.RefusedResolveFailed, nil},
		{fixedResolver{addrs: []netip.Addr{ip("169.254.169.254"), ip("10.0.0.1"), ip("::1"), ip("::ffff:127.0.0.1")}},
			nodeevidence.RefusedResolvedDenied, nil},
		{fixedResolver{addrs: []netip.Addr{ip("10.0.0.1"), ip("2606:2800:220:1::1"), ip("::ffff:93.184.216.34")}},
			"", []string{"[2606:2800:220:1::1]:443", "93.184.216.34:443"}},
		{fixedResolver{addrs: []netip.Addr{ip("2606:2800:220:1::1")}},
			nodeevidence.RefusedUpstreamFailed, []string{"[2606:2800:220:1::1]:443"}},
	}
	for i, tc := range cases {
		dialed = nil
		c, reason := dialPublic(context.Background(), tc.res, dial, ep)
		require.Equal(t, tc.reason, reason, i)
		require.Equal(t, tc.dialed, dialed, i)
		require.Equal(t, reason == "", c != nil, i)
	}
}
