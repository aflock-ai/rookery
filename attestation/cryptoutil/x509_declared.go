// Copyright 2026 The Witness Contributors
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

package cryptoutil

import (
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// ErrLeafAlgorithmUndecided is returned when a signing leaf chains to a root
// that declares leaf algorithms and the leaf's key fits no single declared id:
// none (a P-256 leaf under ecdsa-p384-sha384) or several (a P-384 leaf under
// both ecdsa-p384-sha256 and ecdsa-p384-sha384).
var ErrLeafAlgorithmUndecided = errors.New("signing leaf fits no single algorithm its roots declare")

// rootLeafAlgorithms is one trusted root's declaration: the registry ids a
// leaf chaining to it may sign under.
type rootLeafAlgorithms struct {
	root *x509.Certificate
	ids  []string
}

// WithLeafAlgorithms declares the registry ids a signing leaf that chains to
// root may sign under (crypto-agility.md §3.2, D-1 on the certificate path).
// Every declaring root the leaf chains to narrows the allowed set; the leaf's
// algorithm is then the one allowed id its key fits, and its signature is
// checked under that id alone, never under the scheme its key type implies.
// A leaf that chains to no declaring root verifies as before.
func WithLeafAlgorithms(root *x509.Certificate, ids ...string) X509VerifierOption {
	return func(v *X509Verifier) {
		v.leafAlgorithms = append(v.leafAlgorithms, rootLeafAlgorithms{root: root, ids: append([]string(nil), ids...)})
	}
}

// leafVerifier is the verifier the leaf's signature is checked with: the
// inferred one when no declaring root is reached, else the declared one. A
// root whose reach is undecided refuses only when it could change that
// choice: with no root reached, or when its declaration leaves out the id
// the reached roots chose. Narrowing by a set that holds the chosen id keeps
// that id the one fit, so such a root cannot change the verdict.
func (v *X509Verifier) leafVerifier() (Verifier, error) {
	allowed, undecided, err := v.allowedLeafAlgorithms()
	if err != nil {
		return nil, err
	}
	return v.leafVerifierFrom(allowed, undecided)
}

// leafVerifierFrom decides leafVerifier from the reached roots' intersection
// and the undecided roots.
func (v *X509Verifier) leafVerifierFrom(allowed map[string]bool, undecided []undecidedRoot) (Verifier, error) {
	if allowed == nil {
		// Unreached, the leaf verifies under its inferred scheme; reached, an
		// undecided root would pick its one fit. Equal, it cannot matter.
		inferred := v.inferredLeafAlgorithm()
		for _, u := range undecided {
			if id, err := v.fitLeafAlgorithm(idSet(u.ids)); err != nil || id != inferred {
				return nil, u.err
			}
		}
		return v.verifier, nil
	}
	id, err := v.fitLeafAlgorithm(allowed)
	if err != nil {
		return nil, err
	}
	for _, u := range undecided {
		if !slices.Contains(u.ids, id) {
			return nil, u.err
		}
	}
	return NewVerifierForAlgorithm(id, v.cert.PublicKey)
}

// fitLeafAlgorithm is the one allowed id the leaf's key fits.
func (v *X509Verifier) fitLeafAlgorithm(allowed map[string]bool) (string, error) {
	var fits []string
	for id := range allowed {
		if alg, ok := LookupAlgorithm(id); ok && alg.MatchKey(v.cert.PublicKey) {
			fits = append(fits, id)
		}
	}
	if len(fits) != 1 {
		sort.Strings(fits)
		ids := make([]string, 0, len(allowed))
		for id := range allowed {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		return "", fmt.Errorf("%w: a %T leaf fits %v of %v", ErrLeafAlgorithmUndecided, v.cert.PublicKey, fits, ids)
	}
	return fits[0], nil
}

// inferredLeafAlgorithm is the registry id the undeclared leaf verifier
// checks under, or "" when it names none.
func (v *X509Verifier) inferredLeafAlgorithm() string {
	var id string
	switch iv := v.verifier.(type) {
	case *ECDSAVerifier:
		id = inferAlgorithm(iv.pub, iv.hash, "")
	case *ED25519Verifier:
		id = inferAlgorithm(v.cert.PublicKey, 0, "")
	case *RSAVerifier:
		scheme := SchemeRSAPSS
		if iv.pkcs1v15 {
			scheme = SchemeRSAPKCS1v15
		}
		id = inferAlgorithm(iv.pub, iv.hash, scheme)
	default:
		return ""
	}
	id = strings.TrimPrefix(id, InferredAlgorithmPrefix)
	if _, ok := LookupAlgorithm(id); !ok {
		return ""
	}
	return id
}

func idSet(ids []string) map[string]bool {
	set := make(map[string]bool, len(ids))
	for _, id := range ids {
		set[id] = true
	}
	return set
}

// undecidedRoot is a declaring root the leaf may or may not chain to.
type undecidedRoot struct {
	ids []string
	err error
}

// allowedLeafAlgorithms is the intersection of the declarations of every
// root the leaf chains to (nil when it chains to no declaring root), and the
// declaring roots whose reach could not be decided.
func (v *X509Verifier) allowedLeafAlgorithms() (map[string]bool, []undecidedRoot, error) {
	if len(v.leafAlgorithms) == 0 {
		return nil, nil, nil
	}
	var allowed map[string]bool
	var undecided []undecidedRoot
	path := v.declaredPathPool()
	for _, d := range v.leafAlgorithms {
		if d.root == nil {
			continue
		}
		reached, err := v.chainsTo(d.root, path)
		if errors.Is(err, ErrLeafAlgorithmUndecided) {
			undecided = append(undecided, undecidedRoot{ids: d.ids, err: err})
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if !reached {
			continue
		}
		narrowed := make(map[string]bool, len(d.ids))
		for _, id := range d.ids {
			if allowed == nil || allowed[id] {
				narrowed[id] = true
			}
		}
		allowed = narrowed
	}
	return allowed, undecided, nil
}

// declaredPathPool is the intermediate pool every declaring root is checked
// with. The trusted and declaring roots count as intermediates, ahead of the
// signer's: a subordinate CA the policy also trusts as a root sits under its
// parent, and a signer who leaves it out of the envelope, or buries it under
// decoys, must still meet the parent's declaration.
func (v *X509Verifier) declaredPathPool() *x509.CertPool {
	path := append([]*x509.Certificate(nil), v.roots...)
	for _, d := range v.leafAlgorithms {
		if d.root != nil {
			path = append(path, d.root)
		}
	}
	path = append(path, v.intermediates...)
	// A CA whose extended key usage forbids code signing is on no valid
	// signing path, so it leaves the pool: the search then cannot end on a
	// chain only that usage rules out, and IncompatibleUsage cannot stand in
	// for "no signing path" (crypto/x509 checks usage on every certificate).
	signing := path[:0]
	for _, c := range path {
		if permitsCodeSigning(c) {
			signing = append(signing, c)
		}
	}
	return certificatesToPool(signing)
}

// permitsCodeSigning mirrors crypto/x509's chain usage check for one
// certificate: no extended key usage, anyExtendedKeyUsage, or codeSigning.
func permitsCodeSigning(c *x509.Certificate) bool {
	if len(c.ExtKeyUsage) == 0 && len(c.UnknownExtKeyUsage) == 0 {
		return true
	}
	return slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageAny) || slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageCodeSigning)
}

// ErrLeafAlgorithmNotDeclared is returned when the declarations a leaf
// reaches choose another scheme than the one the verifier checked it under.
var ErrLeafAlgorithmNotDeclared = errors.New("signing leaf was verified under a scheme its roots do not declare")

// RootDeclaration is one root's leaf algorithm declaration
// (WithLeafAlgorithms) for a verifier built without it.
type RootDeclaration struct {
	Root *x509.Certificate
	IDs  []string
}

// CheckLeafAlgorithms asks of a verifier built without declarations whether
// the scheme it checked the leaf under is the one decls would have chosen:
// the same reach (through the verifier's chain and the extra certificates,
// a policy's other roots), fit and undecided rules as WithLeafAlgorithms. It
// returns nil when no declaring root is reached or the declared id is the
// verified one, ErrLeafAlgorithmNotDeclared when they differ, and
// ErrLeafAlgorithmUndecided when reach or fit cannot be decided.
func (v *X509Verifier) CheckLeafAlgorithms(decls []RootDeclaration, extra ...*x509.Certificate) error {
	w := *v
	w.intermediates = append(append([]*x509.Certificate(nil), v.intermediates...), extra...)
	w.leafAlgorithms = nil
	for _, d := range decls {
		w.leafAlgorithms = append(w.leafAlgorithms, rootLeafAlgorithms{root: d.Root, ids: append([]string(nil), d.IDs...)})
	}
	allowed, undecided, err := w.allowedLeafAlgorithms()
	if err != nil {
		return err
	}
	if _, err := w.leafVerifierFrom(allowed, undecided); err != nil {
		return err
	}
	if allowed == nil {
		return nil
	}
	id, err := w.fitLeafAlgorithm(allowed)
	if err != nil {
		return err
	}
	if inferred := w.inferredLeafAlgorithm(); id != inferred {
		return fmt.Errorf("%w: declared %s, verified under %q", ErrLeafAlgorithmNotDeclared, id, inferred)
	}
	return nil
}

// chainsTo reports whether the leaf chains to root through path, under the
// same time and key usage as verifyChain. Each declaring root is asked on its
// own, so a declaration binds even when chain building would have reported
// only a path through another root.
func (v *X509Verifier) chainsTo(root *x509.Certificate, path *x509.CertPool) (bool, error) {
	if !permitsCodeSigning(root) {
		return false, nil
	}
	_, err := v.cert.Verify(x509.VerifyOptions{
		CurrentTime:   v.trustedTime,
		Roots:         certificatesToPool([]*x509.Certificate{root}),
		Intermediates: path,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	})
	return declaredRootReached(root, err)
}

// declaredRootReached reads a chain check against one declaring root.
// crypto/x509 explores every candidate path unless its signature-check
// budget runs out, and returns a chain whenever one is valid. So an
// UnknownAuthorityError or a CertificateInvalidError means no valid path to
// this root exists (an expired or restricted CA on some branch included), and
// the declaration does not apply. Anything else, the spent budget above all,
// means the search did not finish: undecided, and undecided refuses.
func declaredRootReached(root *x509.Certificate, err error) (bool, error) {
	if err == nil {
		return true, nil
	}
	var unknown x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	// TooManyConstraints is a spent budget too (name-constraint comparisons).
	// With usage-forbidding CAs out of the pool, IncompatibleUsage is left to
	// the leaf's own usage, which verifyChain refuses anyway; neither proves
	// the root is out of reach.
	if errors.As(err, &unknown) || (errors.As(err, &invalid) && invalid.Reason != x509.TooManyConstraints && invalid.Reason != x509.IncompatibleUsage) {
		return false, nil
	}
	return false, fmt.Errorf("%w: cannot decide whether the leaf chains to declaring root %q: %v", ErrLeafAlgorithmUndecided, root.Subject.String(), err)
}
