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

package policy

import (
	"errors"
	"fmt"
	"strings"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

// A boundary record is credited only when a node signed it (judge#12665
// ask 2; judge docs/design/alps-2-boundary-attestation.md, Decided; judge
// docs/architecture/alps2-contract.md A11). A launch-boundary, launch-privilege
// or launch-egress statement describes the cage an agent ran in; signed by
// that agent it is the agent describing its own cage. This rule is about the
// signer's class only: which node may sign is the functionary's to pin (an
// exact node ID), and binding a record to the node that launched a given run
// is nodeevidence.Verify's (B1, B2), against the registration. A functionary cannot express "not an agent": the
// tenant-wide `tenant/<t>/*` glob admits nodes and agents alike, and a pinned
// public key names no principal at all. So the rule sits beside the
// functionary match, at every place a signer of an external is admitted, and
// a step that requires such a record is refused at load because a node signs
// no collection.

// nodeObservedTypePrefixes are the predicate families only a node signs. A
// prefix, so a version added later is covered before anyone remembers to
// list it.
var nodeObservedTypePrefixes = []string{
	"https://aflock.ai/attestations/launch-boundary/",
	"https://aflock.ai/attestations/launch-privilege/",
	"https://aflock.ai/attestations/launch-egress/",
}

// nodeObservedType reports whether predicateType, in any spelling the engine
// treats as equivalent, names a node record. Case-folded, so a spelling that
// differs only in case cannot slip past the prefix.
func nodeObservedType(predicateType string) bool {
	for _, t := range append([]string{predicateType}, externalPredicateTypes(predicateType)...) {
		lower := strings.ToLower(t)
		for _, p := range nodeObservedTypePrefixes {
			if strings.HasPrefix(lower, p) {
				return true
			}
		}
	}
	return false
}

// ErrBoundarySignerNotNode refuses a node record whose signer is not exactly
// a node: an agent, a person, a bare key, or a leaf that only looks like a
// node.
type ErrBoundarySignerNotNode struct {
	PredicateType string
	Signer        string
	Step          string
}

func (e ErrBoundarySignerNotNode) Error() string {
	if e.Step != "" {
		return fmt.Sprintf("step %q requires %s, which only a node signs; a node signs no collection, so the record in a collection is its signer's own claim (judge#12665)", e.Step, e.PredicateType)
	}
	return fmt.Sprintf("%s is credited only when a node signed it, and its signer %s is not a node: a boundary record signed by the agent it describes credits nothing (judge#12665)", e.PredicateType, e.Signer)
}

// boundarySigner returns nil when predicateType is not a node record, or when
// v is an X.509 leaf whose one URI SAN is an exact node SPIFFE ID and that
// carries no email: the same shape the principal classifier reads as a node
// (standards.spiffePrincipal). Anything else, including a bare key, is
// refused: a signer whose principal cannot be read is not a node.
func boundarySigner(predicateType string, v cryptoutil.Verifier) error {
	if !nodeObservedType(predicateType) {
		return nil
	}
	x, ok := v.(*cryptoutil.X509Verifier)
	if !ok {
		id, _ := v.KeyID()
		return ErrBoundarySignerNotNode{PredicateType: predicateType, Signer: "key " + id + " (a bare key names no principal)"}
	}
	c := x.Certificate()
	if len(c.URIs) == 1 && c.URIs[0] != nil && len(c.EmailAddresses) == 0 {
		if _, _, _, exact := nodeevidence.ParseNodeSPIFFEID(c.URIs[0].String()); exact {
			return nil
		}
	}
	names := make([]string, 0, len(c.URIs)+len(c.EmailAddresses))
	for _, u := range c.URIs {
		if u != nil {
			names = append(names, u.String())
		}
	}
	names = append(names, c.EmailAddresses...)
	return ErrBoundarySignerNotNode{PredicateType: predicateType, Signer: fmt.Sprintf("%q", names)}
}

// admitExternalSigner is the functionary match for one signer of an external
// of predicateType: some functionary admits v, and v may vouch for that
// predicate type. It returns every functionary's refusal when none admits v.
//
// For a node record a functionary admits only through its certificate
// constraint: a PublicKeyID match returns before any chain is checked
// (Functionary.Validate), so the leaf's node SAN would be whatever the key's
// holder wrote into a certificate it made itself. The pinned key is dropped
// from the match; a functionary with roots still admits through them.
func admitExternalSigner(predicateType string, functionaries []Functionary, v cryptoutil.Verifier, trustBundles map[string]TrustBundle) []error {
	nodeRecord := nodeObservedType(predicateType)
	keyID, _ := v.KeyID()
	var causes []error
	for _, f := range functionaries {
		pinned := nodeRecord && f.PublicKeyID != "" && f.PublicKeyID == keyID
		if nodeRecord {
			f.PublicKeyID = ""
		}
		if err := f.Validate(v, trustBundles); err != nil {
			if pinned {
				err = errors.Join(ErrBoundarySignerNotNode{PredicateType: predicateType,
					Signer: "key " + keyID + " (a pinned key names no principal; only a certificate under the functionary's roots does)"}, err)
			}
			causes = append(causes, err)
			continue
		}
		if err := boundarySigner(predicateType, v); err != nil {
			return []error{err}
		}
		return nil
	}
	if len(causes) == 0 {
		causes = append(causes, fmt.Errorf("no functionary"))
	}
	return causes
}

// validateNodeObservedStep refuses a step that requires a node record.
func validateNodeObservedStep(name string, step Step) error {
	for _, a := range step.Attestations {
		if nodeObservedType(a.Type) {
			return ErrBoundarySignerNotNode{PredicateType: a.Type, Step: name}
		}
	}
	return nil
}
