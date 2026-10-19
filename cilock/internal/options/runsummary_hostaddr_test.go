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

package options

import (
	"bytes"
	"net"
	"strconv"
	"strings"
	"testing"
)

// realHostAddresses lists this machine's own non-loopback interface
// addresses, the set the run summary must never print unasked (#13622).
func realHostAddresses(t *testing.T) []string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatalf("read interface addresses: %v", err)
	}
	var out []string
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok || ipn.IP.IsLoopback() {
			continue
		}
		out = append(out, ipn.IP.String())
	}
	return out
}

// egressShapes renders an address in every label shape cilock's egress
// classifier can put one in (cli/run.go egressEndpoint): a bare destination,
// an inbound channel with and without a port, an unclassified syscall, and an
// unclassified family.
func egressShapes(addr string) []string {
	hp := net.JoinHostPort(addr, strconv.Itoa(8443))
	return []string{
		hp,
		"inbound:AF_INET:" + hp,
		"inbound:AF_INET6:" + addr,
		"unclassified-syscall:sendto:" + net.JoinHostPort(addr, "53"),
		"unclassified-family:AF_42:" + hp,
	}
}

// renderEveryMode returns the output of every summary renderer a default run
// can reach: the full human report, the short line on success and failure
// (--summary none prints the short line on failure), and the --json result.
func renderEveryMode(t *testing.T, s *RunSummary) map[string]string {
	t.Helper()
	out := map[string]string{}
	var b bytes.Buffer
	s.WriteHuman(&b)
	out["full"] = b.String()
	b.Reset()
	s.WriteShort(&b, false, "")
	out["short"] = b.String()
	b.Reset()
	s.WriteShort(&b, true, "")
	out["short-failed"] = b.String()
	b.Reset()
	if err := s.WriteJSON(&b); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	out["json"] = b.String()
	return out
}

// TestRunSummary_DefaultOutputNeverNamesTheHostsOwnAddresses is the #13622
// property, quantified over every non-loopback address of this machine's own
// interfaces, every egress label shape, and every output mode: no default-mode
// output contains the address. Adobe screen-records terminals, and the egress
// line was printing the build agent's own public IPs.
func TestRunSummary_DefaultOutputNeverNamesTheHostsOwnAddresses(t *testing.T) {
	own := realHostAddresses(t)
	if len(own) == 0 {
		t.Skip("this machine has no non-loopback interface address to test with")
	}
	for _, addr := range own {
		for _, entry := range egressShapes(addr) {
			s := sampleSummary()
			s.Tracing = "ebpf"
			// Alone in the list, so the three-entry truncation of the human
			// line cannot hide it from the assertion.
			s.NetworkEgress = []string{entry}
			for mode, out := range renderEveryMode(t, s) {
				if strings.Contains(out, addr) {
					t.Errorf("%s output names this host's own address %s (egress entry %q):\n%s", mode, addr, entry, out)
				}
			}
			var b bytes.Buffer
			s.WriteHuman(&b)
			if !strings.Contains(b.String(), "external egress observed (ebpf trace: ") {
				t.Errorf("the egress observation itself must still be reported for %q:\n%s", entry, b.String())
			}
		}
	}
}

// withInterfaces swaps the interface-address source for the test.
func withInterfaces(t *testing.T, addrs []net.Addr, err error) {
	t.Helper()
	prev := interfaceAddrs
	interfaceAddrs = func() ([]net.Addr, error) { return addrs, err }
	t.Cleanup(func() { interfaceAddrs = prev })
}

func ipNet(s string) net.Addr { return &net.IPNet{IP: net.ParseIP(s)} }

// TestRunSummary_PublicHostAddressesAreMaskedAndNeighboursAreNot pins the
// public case the worker may not have: a routable v4 and v6 address on this
// host's interfaces are masked in every shape and mode, while loopback and an
// address that merely starts with the same digits stay as observed.
func TestRunSummary_PublicHostAddressesAreMaskedAndNeighboursAreNot(t *testing.T) {
	own := []string{"203.0.113.7", "2001:db8::7"}
	withInterfaces(t, []net.Addr{ipNet(own[0]), ipNet(own[1]), ipNet("127.0.0.1"), ipNet("::1")}, nil)
	for _, addr := range own {
		for _, entry := range egressShapes(addr) {
			s := sampleSummary()
			s.Tracing = "ebpf"
			s.NetworkEgress = []string{entry}
			for mode, out := range renderEveryMode(t, s) {
				if strings.Contains(out, addr) {
					t.Errorf("%s output names this host's own address %s (egress entry %q):\n%s", mode, addr, entry, out)
				}
			}
			var b bytes.Buffer
			s.WriteHuman(&b)
			if !strings.Contains(b.String(), HostAddressLabel) {
				t.Errorf("masked destination must say it was this host for %q:\n%s", entry, b.String())
			}
		}
	}

	// Every neighbour of an own address, in every shape that can hold it: a
	// longer v4, a v6 that extends the own one by a group (which a substring
	// match bounded by ':' took for the own address plus a port), and loopback.
	neighbours := []string{
		"203.0.113.70:443",
		"inbound:AF_INET:203.0.113.70",
		"inbound:AF_INET6:2001:db8::7:1",
		"2001:db8::7:1",
		"[2001:db8::7:1]:443",
		"unclassified-syscall:sendto:[2001:db8::7:1]:53",
		"[2001:db8::70]:443",
		"loopback:127.0.0.1:5432",
		"loopback:[::1]:5432",
	}
	for _, keep := range neighbours {
		s := sampleSummary()
		s.Tracing = "ebpf"
		s.NetworkEgress = []string{keep}
		var b bytes.Buffer
		s.WriteHuman(&b)
		if !strings.Contains(b.String(), "(ebpf trace: "+keep+")") {
			t.Errorf("destination %q is not this host and must be shown as observed:\n%s", keep, b.String())
		}
	}

	// The label and port survive the mask, so the channel stays legible.
	masked := [][2]string{
		{"203.0.113.7:8443", HostAddressLabel + ":8443"},
		{"[2001:db8::7]:8443", HostAddressLabel + ":8443"},
		{"inbound:AF_INET6:2001:db8::7", "inbound:AF_INET6:" + HostAddressLabel},
		{"inbound:AF_INET:203.0.113.7:8443", "inbound:AF_INET:" + HostAddressLabel + ":8443"},
		{"unclassified-family:AF_42:[2001:db8::7]:9", "unclassified-family:AF_42:" + HostAddressLabel + ":9"},
	}
	for _, c := range masked {
		s := sampleSummary()
		s.NetworkEgress = []string{c[0]}
		if got := s.displayedEgress(false); len(got) != 1 || got[0] != c[1] {
			t.Errorf("displayedEgress(%q) = %v, want [%s]", c[0], got, c[1])
		}
	}
}

// TestRunSummary_HostAddressesOnlyWhenRequested: an explicit --summary full
// shows the host's own address in the human report; the --json result masks
// it regardless, since --summary never shapes --json.
func TestRunSummary_HostAddressesOnlyWhenRequested(t *testing.T) {
	withInterfaces(t, []net.Addr{ipNet("203.0.113.7")}, nil)
	s := sampleSummary()
	s.Tracing = "ebpf"
	s.NetworkEgress = []string{"203.0.113.7:8443"}
	s.ShowHostAddresses = true
	var b bytes.Buffer
	s.WriteHuman(&b)
	if !strings.Contains(b.String(), "external egress observed (ebpf trace: 203.0.113.7:8443)") {
		t.Errorf("a requested full summary must name the address:\n%s", b.String())
	}
	b.Reset()
	if err := s.WriteJSON(&b); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "203.0.113.7") {
		t.Errorf("--json must mask the host's address whatever --summary says:\n%s", b.String())
	}
	if s.NetworkEgress[0] != "203.0.113.7:8443" {
		t.Errorf("rendering must not rewrite the summary's own egress list: %v", s.NetworkEgress)
	}
}

// TestRunSummary_UnreadableInterfacesWithholdEveryDestination: when this
// host's addresses cannot be read, none of the destinations can be shown to be
// someone else's, so all are withheld and the egress still reads as observed.
func TestRunSummary_UnreadableInterfacesWithholdEveryDestination(t *testing.T) {
	withInterfaces(t, nil, net.UnknownNetworkError("netlink"))
	s := sampleSummary()
	s.Tracing = "ebpf"
	s.NetworkEgress = []string{"203.0.113.7:8443", "proxy.golang.org:443"}
	for mode, out := range renderEveryMode(t, s) {
		if strings.Contains(out, "203.0.113.7") || strings.Contains(out, "proxy.golang.org") {
			t.Errorf("%s output printed a destination it could not vet:\n%s", mode, out)
		}
	}
	var b bytes.Buffer
	s.WriteHuman(&b)
	if !strings.Contains(b.String(), "external egress observed (ebpf trace: "+hostWithheldLabel) {
		t.Errorf("withheld egress must still be reported as egress:\n%s", b.String())
	}
}

func TestSummaryRequested(t *testing.T) {
	env := func(v string) func(string) string {
		return func(k string) string {
			if k == SummaryEnv {
				return v
			}
			return ""
		}
	}
	cases := []struct {
		name    string
		changed bool
		env     string
		want    bool
	}{
		{"default", false, "", false},
		{"blank env", false, "  ", false},
		{"flag", true, "", true},
		{"env", false, "full", true},
	}
	for _, c := range cases {
		if got := SummaryRequested(c.changed, env(c.env)); got != c.want {
			t.Errorf("%s: SummaryRequested = %v, want %v", c.name, got, c.want)
		}
	}
}
