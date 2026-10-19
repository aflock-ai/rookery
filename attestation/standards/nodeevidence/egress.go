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

package nodeevidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/invopop/jsonschema"
)

// Egress profile v2 contracts (docs/design/planned/alps2-egress-profile.md).
// This file holds the parts no launch-boundary/v3 consumer reads: the
// allowlist format the node, the proxy and the verifier share, and the
// session-end statement launch-egress/v1. The receipt's own egress block
// changes in a later, versioned step.

// EgressLogPredicateType is the node-signed statement that closes a launch
// under the proxy profile. Subjects are SubjectSessionKey and SubjectNodeKey,
// as on the receipt.
const EgressLogPredicateType = "https://aflock.ai/attestations/launch-egress/v1"

// MaxAllowlist bounds an allowlist file. A longer one is refused, never cut.
const MaxAllowlist = 64

// Endpoint is one allowlist entry: an exact DNS name and port.
type Endpoint struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

func (e Endpoint) String() string { return e.Host + ":" + strconv.Itoa(e.Port) }

// ParseAllowlist reads an allowlist file. It accepts exactly the bytes
// RenderAllowlist writes for some list: one "host:port" per line, each line
// ending in LF, sorted by host then port, no duplicates, between 1 and
// MaxAllowlist entries. A host is a lowercase LDH name of two or more labels
// whose last label is not all digits, so no IP literal, wildcard, trailing
// dot or single-label name gets through. The node, the proxy and the verifier
// all call this; none re-derives it.
func ParseAllowlist(b []byte) ([]Endpoint, error) {
	if len(b) == 0 || b[len(b)-1] != '\n' {
		return nil, errors.New("allowlist: want one or more LF-terminated lines")
	}
	lines := strings.Split(string(b[:len(b)-1]), "\n")
	if len(lines) > MaxAllowlist {
		return nil, fmt.Errorf("allowlist: %d entries, at most %d", len(lines), MaxAllowlist)
	}
	eps := make([]Endpoint, 0, len(lines))
	for i, line := range lines {
		ep, err := parseEndpoint(line)
		if err != nil {
			return nil, fmt.Errorf("allowlist line %d: %w", i+1, err)
		}
		if i > 0 && !endpointLess(eps[i-1], ep) {
			return nil, fmt.Errorf("allowlist line %d: entries must be sorted by host then port, without duplicates", i+1)
		}
		eps = append(eps, ep)
	}
	if !bytes.Equal(RenderAllowlist(eps), b) {
		return nil, errors.New("allowlist: not in canonical form")
	}
	return eps, nil
}

// RenderAllowlist is the canonical byte form of a list ParseAllowlist
// returned. It does not sort or deduplicate; callers pass a parsed list.
func RenderAllowlist(eps []Endpoint) []byte {
	var b bytes.Buffer
	for _, e := range eps {
		b.WriteString(e.String())
		b.WriteByte('\n')
	}
	return b.Bytes()
}

// AllowlistSHA256 is the allowlist's digest: SHA-256 of its canonical bytes,
// which for an accepted file are the file's own bytes. Pass a parsed list.
func AllowlistSHA256(eps []Endpoint) string {
	sum := sha256.Sum256(RenderAllowlist(eps))
	return hex.EncodeToString(sum[:])
}

func endpointLess(a, b Endpoint) bool {
	if a.Host != b.Host {
		return a.Host < b.Host
	}
	return a.Port < b.Port
}

func parseEndpoint(s string) (Endpoint, error) {
	host, port, ok := strings.Cut(s, ":")
	if !ok {
		return Endpoint{}, errors.New("want host:port")
	}
	if err := checkHost(host); err != nil {
		return Endpoint{}, err
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 || strconv.Itoa(p) != port {
		return Endpoint{}, fmt.Errorf("port %q: want 1 to 65535 in plain decimal", port)
	}
	return Endpoint{Host: host, Port: p}, nil
}

func checkHost(h string) error {
	if len(h) > 253 {
		return fmt.Errorf("host is %d bytes, at most 253", len(h))
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return fmt.Errorf("host %q: want a name of two or more labels", h)
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return fmt.Errorf("host %q: label %q is empty, too long, or starts or ends with a dash", h, l)
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return fmt.Errorf("host %q: byte %#x is not lowercase LDH", h, c)
			}
		}
	}
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return fmt.Errorf("host %q: last label is numeric, so it reads as an address", h)
	}
	return nil
}

// ALPN values a launch-egress connection may carry. The proxy maps every
// client-offered identifier onto these, so no agent-chosen bytes reach a
// node-signed statement.
const (
	ALPNH2     = "h2"
	ALPNHTTP11 = "http/1.1"
	ALPNOther  = "other"
)

// Refusal reasons. A refusal records only its reason and a count, never the
// host the agent asked for.
const (
	RefusedNotAllowlisted  = "not-allowlisted"
	RefusedNotConnect      = "not-connect"
	RefusedBadAuthority    = "bad-authority"
	RefusedResolvedDenied  = "resolved-address-denied"
	RefusedResolveFailed   = "resolve-failed"
	RefusedNotTLS          = "not-tls"
	RefusedSNIMismatch     = "sni-mismatch"
	RefusedECH             = "ech"
	RefusedConnectionLimit = "connection-limit"
	RefusedUpstreamFailed  = "upstream-failed"
)

// MaxEgressConnections caps LaunchEgress.Connections. Endpoints is bounded by
// MaxAllowlist and is always exact; ConnectionsOmitted counts what the cap
// left out.
const MaxEgressConnections = 4096

// LaunchEgress is launch-egress/v1. When Status is not observed nothing was
// read: ProxyAllowlistSHA256 is "" and every table is []. Schema() enforces
// both shapes.
type LaunchEgress struct {
	LaunchID             string             `json:"launch_id" jsonschema:"pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	ReceiptGitoid        string             `json:"receipt_gitoid" jsonschema:"pattern=^gitoid:blob:sha256:[0-9a-f]{64}$"`
	Status               string             `json:"status" jsonschema:"enum=observed,enum=failed"`
	ListenerInode        uint64             `json:"listener_inode" jsonschema:"minimum=1"`
	ProxyAllowlistSHA256 string             `json:"proxy_allowlist_sha256"`
	StartedAt            time.Time          `json:"started_at"`
	EndedAt              time.Time          `json:"ended_at"`
	Endpoints            []EgressEndpoint   `json:"endpoints" jsonschema:"maxItems=64"`
	Connections          []EgressConnection `json:"connections" jsonschema:"maxItems=4096"`
	ConnectionsOmitted   int64              `json:"connections_omitted" jsonschema:"minimum=0"`
	Refused              []EgressRefusal    `json:"refused"`
}

// EgressEndpoint is the exact aggregate for one allowlisted endpoint.
type EgressEndpoint struct {
	Host        string    `json:"host" jsonschema:"minLength=1"`
	Port        int       `json:"port" jsonschema:"minimum=1,maximum=65535"`
	Connections int64     `json:"connections" jsonschema:"minimum=1"`
	BytesUp     int64     `json:"bytes_up" jsonschema:"minimum=0"`
	BytesDown   int64     `json:"bytes_down" jsonschema:"minimum=0"`
	FirstAt     time.Time `json:"first_at"`
	LastAt      time.Time `json:"last_at"`
	OpenMS      int64     `json:"open_ms" jsonschema:"minimum=0"`
}

// EgressConnection is one tunnel the proxy allowed.
type EgressConnection struct {
	Host      string    `json:"host" jsonschema:"minLength=1"`
	Port      int       `json:"port" jsonschema:"minimum=1,maximum=65535"`
	ALPN      []string  `json:"alpn"`
	OpenedAt  time.Time `json:"opened_at"`
	ClosedAt  time.Time `json:"closed_at"`
	BytesUp   int64     `json:"bytes_up" jsonschema:"minimum=0"`
	BytesDown int64     `json:"bytes_down" jsonschema:"minimum=0"`
}

// EgressRefusal counts refusals of one reason.
type EgressRefusal struct {
	Reason string `json:"reason" jsonschema:"enum=not-allowlisted,enum=not-connect,enum=bad-authority,enum=resolved-address-denied,enum=resolve-failed,enum=not-tls,enum=sni-mismatch,enum=ech,enum=connection-limit,enum=upstream-failed"`
	Count  int64  `json:"count" jsonschema:"minimum=1"`
}

// EgressLogSchema is the JSON Schema of launch-egress/v1.
func EgressLogSchema() *jsonschema.Schema { return jsonschema.Reflect(&LaunchEgress{}) }

// JSONSchemaExtend pins every ALPN entry to the closed set. It replaces the
// member's schema whole rather than reading the properties map, whose type
// differs between the jsonschema versions consumers resolve (schema.go).
func (EgressConnection) JSONSchemaExtend(s *jsonschema.Schema) {
	most := uint64(3)
	s.Properties.Set("alpn", &jsonschema.Schema{Type: "array", MaxItems: &most, UniqueItems: true,
		Items: &jsonschema.Schema{Type: "string", Enum: []any{ALPNH2, ALPNHTTP11, ALPNOther}}})
}

// JSONSchemaExtend makes the statement conditional on status, like Mounts:
// an observed log carries the applied allowlist digest, and a failed one
// carries "" and empty tables, so a producer cannot claim what it never read.
func (LaunchEgress) JSONSchemaExtend(s *jsonschema.Schema) {
	none := uint64(0)
	empty := func() *jsonschema.Schema { return &jsonschema.Schema{MaxItems: &none} }
	s.If = obj(member{statusMember, &jsonschema.Schema{Const: StatusObserved}})
	s.If.Required = []string{statusMember}
	s.Then = obj(member{"proxy_allowlist_sha256", &jsonschema.Schema{Pattern: "^[0-9a-f]{64}$"}})
	s.Else = obj(member{"proxy_allowlist_sha256", &jsonschema.Schema{Const: ""}},
		member{"endpoints", empty()}, member{"connections", empty()}, member{"refused", empty()})
}
