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
	"crypto/sha1" //nolint:gosec // UUIDv5 is defined over SHA-1 (RFC 9562 §5.5); it names, it does not authenticate.
	"encoding/hex"
	"errors"
	"net/url"
	"regexp"
	"strings"

	"github.com/aflock-ai/rookery/attestation/spiffeid"
)

// A node's SPIFFE ID (docs/design/planned/alps2-node-spiffe.md section 3.1,
// decided by Cole 2026-10-21):
//
//	spiffe://<trust-domain>/tenant/<tenant-uuid>/node/<node-uuid>
//
// It lives in the agents' trust domain and is told apart from an agent by
// its path, as SPIRE tells a node SVID from a workload SVID. <node-uuid> is
// NodeUUID: UUIDv5 of the tenant and the EK digest, stable across
// re-registration, which a verifier recomputes from the registration it
// already holds. Linux and TPM only at v5.0. A node leaf signs only the
// node's own receipts and egress records; it is never the signer of record
// for a collection, a policy, a push or a commit
// (docs/architecture/pushgate-agent-policy-contract.md, "Node principal").
// The SAN is a name: the TPM facts are in the registration, not the leaf.
//
// This file is the one definition of that string. The platform's token mint
// and every classifier call it, so the shape the platform issues and the
// shape a verifier recognises cannot drift apart.

const (
	nodeSPIFFEFormatPrefix = "spiffe://"
	segTenant              = "tenant"
	segNode                = "node"
)

var (
	// lowerUUID is the canonical lowercase UUID; the nil UUID is refused
	// separately because it names nothing that can exist.
	lowerUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	// trustDomainRE is the SPIFFE trust domain alphabet, lowercase only
	// (SPIFFE-ID §2.1).
	trustDomainRE = regexp.MustCompile(`^[a-z0-9._-]+$`)
	// spiffeSegmentRE is one SPIFFE path segment's alphabet (SPIFFE-ID §2.2).
	spiffeSegmentRE = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

const nilUUID = "00000000-0000-0000-0000-000000000000"

func validNodeIDPart(s string) bool { return lowerUUID.MatchString(s) && s != nilUUID }

// NodeSPIFFEID renders the SPIFFE ID of one approved node. It refuses an
// empty or non-canonical trust domain, and a tenant or node that is not a
// lowercase, non-nil UUID, rather than render an ID that names nothing.
func NodeSPIFFEID(trustDomain, tenantID, nodeID string) (string, error) {
	if !trustDomainRE.MatchString(trustDomain) {
		return "", errors.New("node SPIFFE id: the trust domain is empty or not a lowercase SPIFFE trust domain")
	}
	if !validNodeIDPart(tenantID) || !validNodeIDPart(nodeID) {
		return "", errors.New("node SPIFFE id: the tenant and node must be lowercase, non-nil UUIDs")
	}
	return nodeSPIFFEFormatPrefix + trustDomain + "/tenant/" + tenantID + "/node/" + nodeID, nil
}

// ParseNodeSPIFFEID accepts exactly the shape NodeSPIFFEID renders: no
// extra or missing segment, no glob, no case folding, no nil UUID. Anything
// else, an agent ID included, is not a node.
func ParseNodeSPIFFEID(id string) (trustDomain, tenantID, nodeID string, ok bool) {
	rest, found := strings.CutPrefix(id, nodeSPIFFEFormatPrefix)
	if !found {
		return "", "", "", false
	}
	parts := strings.Split(rest, "/")
	if len(parts) != 5 || parts[1] != segTenant || parts[3] != segNode {
		return "", "", "", false
	}
	if !trustDomainRE.MatchString(parts[0]) || !validNodeIDPart(parts[2]) || !validNodeIDPart(parts[4]) {
		return "", "", "", false
	}
	return parts[0], parts[2], parts[4], true
}

// The UUIDv5 name prefixes separate a node name from any other UUIDv5 a
// tenant namespace might later carry, and the two node name spaces from each
// other: a TPM node is named by its EK, a Secure Enclave node by its own key.
const (
	nodeUUIDNamePrefix   = "node-ek:"
	nodeSEUUIDNamePrefix = "node-se:"
)

// NodeUUID is the node segment of a node's SPIFFE ID: UUIDv5 (RFC 9562 §5.5)
// with the tenant UUID as namespace and "node-ek:" + the EK's SPKI SHA-256
// (lowercase hex) as name. Both inputs are in node-registration, so B2
// recomputes it exactly. The same TPM in another tenant is another node; the
// same TPM re-approved in the same tenant is the same node (Cole, 2026-10-21).
func NodeUUID(tenantID, ekSPKISHA256 string) (string, error) {
	return nodeUUID(nodeUUIDNamePrefix, tenantID, ekSPKISHA256)
}

// NodeSEUUID is NodeUUID for an App-Attested Secure Enclave node, which has
// no EK: the name is "node-se:" + the node key's own SPKI SHA-256
// (alps2-mac-node-attestation.md section 4). A new Enclave key is a new node.
func NodeSEUUID(tenantID, nodeSPKISHA256 string) (string, error) {
	return nodeUUID(nodeSEUUIDNamePrefix, tenantID, nodeSPKISHA256)
}

func nodeUUID(prefix, tenantID, spkiSHA256 string) (string, error) {
	if !validNodeIDPart(tenantID) {
		return "", errors.New("node uuid: the tenant must be a lowercase, non-nil UUID")
	}
	if !isHex64(spkiSHA256) {
		return "", errors.New("node uuid: the key digest must be 64 lowercase hex characters")
	}
	ns, _ := hex.DecodeString(strings.ReplaceAll(tenantID, "-", ""))
	h := sha1.New() //nolint:gosec // see the import
	h.Write(ns)
	h.Write([]byte(prefix + spkiSHA256))
	u := h.Sum(nil)[:16]
	u[6] = (u[6] & 0x0f) | 0x50 // version 5
	u[8] = (u[8] & 0x3f) | 0x80 // RFC 9562 variant
	x := hex.EncodeToString(u)
	return x[0:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:32], nil
}

// LooksLikeNode is spiffeid.LooksLikeNode: the broad node detector lives in a
// standard-library-only package so the edge Worker's wasm build can share it
// without this package's schema dependencies.
func LooksLikeNode(u *url.URL) bool { return spiffeid.LooksLikeNode(u) }

// ValidSPIFFEID reports whether u is a SPIFFE ID in exactly the grammar of
// SPIFFE-ID §2: scheme spiffe; a lowercase trust domain of [a-z0-9._-] with
// no port, userinfo, query or fragment; and a path of one or more segments of
// [A-Za-z0-9._-], none empty, none "." or "..", no trailing slash and no
// percent-encoding at all. Anything else, non-ASCII and Unicode lookalikes
// included, is not a SPIFFE ID, and a classifier that would promote one to a
// principal must refuse it instead of deciding what it resolves to.
func ValidSPIFFEID(u *url.URL) bool {
	return u != nil && spiffeAuthorityOnly(u) && validSPIFFEPath(u)
}

// spiffeAuthorityOnly: the spiffe scheme and a lowercase trust domain, and
// nothing else a URL can carry around them.
func spiffeAuthorityOnly(u *url.URL) bool {
	extras := u.Opaque + u.RawQuery + u.Fragment + u.RawFragment + u.Port() + u.RawPath
	return u.Scheme == "spiffe" && u.User == nil && !u.ForceQuery && extras == "" && trustDomainRE.MatchString(u.Host)
}

// validSPIFFEPath: one or more [A-Za-z0-9._-] segments, none empty or a dot
// segment, with no percent-encoding anywhere.
func validSPIFFEPath(u *url.URL) bool {
	rest, ok := strings.CutPrefix(u.Path, "/")
	if !ok || rest == "" || strings.Contains(u.EscapedPath(), "%") {
		return false
	}
	for _, seg := range strings.Split(rest, "/") {
		if seg == "." || seg == ".." || !spiffeSegmentRE.MatchString(seg) {
			return false
		}
	}
	return true
}
