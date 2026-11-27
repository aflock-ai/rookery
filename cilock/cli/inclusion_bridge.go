// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

package cli

import (
	"crypto"
	"encoding/hex"
	"encoding/json"
	"path/filepath"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/fileinventory"
	"github.com/aflock-ai/rookery/attestation/log"
	inclusionproof "github.com/aflock-ai/rookery/plugins/attestors/inclusion-proof"
)

// Predicate types used to recognise the evidence the bridge consumes.
const (
	collectionPredicateType = "https://aflock.ai/attestation-collection/v0.1"
	productTreeType         = "https://aflock.ai/attestations/product/v0.3"
	// productTreeTypeV04 is decoded, never produced yet (#12498): the same
	// tree commitment plus signed digest sources, which the bridge ignores.
	productTreeTypeV04 = "https://aflock.ai/attestations/product/v0.4"
	materialTreeType   = "https://aflock.ai/attestations/material/v0.3"
)

// treeCommitment is a (merkleRoot, treeSize) pair pulled from a product or
// material v0.3 sub-attestor inside a loaded collection. Per RFC 6962 and
// the CVE-2026-22703 defence, BOTH values are taken from the collection's
// signed predicate — never from an inclusion-proof envelope, which could
// otherwise pick its own tree size.
type treeCommitment struct {
	rootHex  string
	treeSize uint64
	// leaves is the per-file (path → fileDigest) set for this tree. Product
	// leaves are always inlined in the v0.3 predicate; material leaves are
	// inlined by default but may be detached into a companion manifest, in
	// which case they are resolved by the digest the signed predicate names —
	// and only when that predicate also signed manifestUploaded:true
	// (companionPublished). A predicate that signed false, or predates the
	// field, is bridged as leaf-less even when a matching companion is loaded.
	// The single-leaf reconstruct and inclusion-proof paths remain as
	// fallbacks for a predicate that carries neither. NEVER trusted without
	// first reconstructing the tree and confirming it folds back to rootHex —
	// that check is identical whichever home the leaves came from.
	leaves map[string]string
}

// expandSubjectsWithInclusionProofs bridges a primary artifact (a plain file
// digest, e.g. from --artifactfile) to a product/material Merkle-tree
// collection whose only subject is the tree:products root.
//
// The verifier matches collections to a step by subject digest. A binary
// committed as a product carries the tree ROOT as the collection subject,
// not its own file hash, so `cilock verify <binary>` finds nothing. This
// pass repairs that with three resolution paths, in order of generality:
//
//   - Inline leaves (default): product/material v0.3 predicates embed the
//     per-file leaves. A requested digest matching a leaf is provably in the
//     tree once the leaves reconstruct to the signed root — no path, no
//     sidecar, no inclusion-proof envelope. Resolves any file of a multi-file
//     build from the signed collection alone.
//   - Single-leaf reconstruct: fallback when a predicate carries no inline
//     leaves and the artifact is the SOLE product (treeSize==1) — the root IS
//     the leaf hash; reconstruct it from the digest. (Path-independent in v0.3.)
//   - Inclusion-proof envelope: for selective disclosure, RFC 6962-verify a
//     separate proof's audit path against the trusted (root, treeSize).
//
// On success each path adds the tree root as an additional subject so the
// collection now matches.
//
// Safety:
//   - Inline leaves are reconstructed via the canonical BuildSidecar and the
//     recomputed root MUST equal the collection's signed root, fail closed
//     (mirrors product/material.VerifyInlineLeaves).
//   - treeSize and root come from the collection's predicate (CVE-2026-22703).
//   - The audit-path check (inclusionproof.Attestor.Verify) means forging
//     inclusion of a file NOT in the tree is a Merkle second-preimage attack.
//   - Adding a tree root as a candidate subject grants NO trust on its own:
//     the policy engine still verifies the matched collection's signature
//     against the step functionary. A bogus collection+proof pair is rejected
//     downstream at signature verification.
func expandSubjectsWithInclusionProofs(subjects []cryptoutil.DigestSet, envelopes []dsse.Envelope, artifactPath, artifactDigestHex string) []cryptoutil.DigestSet {
	return expandSubjectsWithInventoryLookup(subjects, envelopes, artifactPath, artifactDigestHex, indexMaterialManifests(envelopes).lookup)
}

func expandSubjectsWithInventoryLookup(subjects []cryptoutil.DigestSet, envelopes []dsse.Envelope, artifactPath, artifactDigestHex string, inventoryLookup func(string) ([]byte, bool)) []cryptoutil.DigestSet { //nolint:gocognit,gocyclo,funlen // single-pass primary-artifact→tree bridge: collection-commitment parse, inclusion-proof verify, and single-leaf reconstruct share the CVE-2026-22703 treeSize/root checks; splitting would fragment the trust trail
	requested := map[string]bool{}
	for _, ds := range subjects {
		for dv, h := range ds {
			if dv.Hash == crypto.SHA256 && !dv.GitOID {
				requested[h] = true
			}
		}
	}
	if len(requested) == 0 {
		return subjects
	}

	// Index any detached material manifests carried alongside the collections.
	// Built from the SAME envelope set the bridge already trusts as input; this
	// adds no fetch path, only a second place the leaves may legitimately live.
	manifests := indexMaterialManifests(envelopes)

	var (
		commitments []treeCommitment
		proofs      []*inclusionproof.Attestor
	)
	for _, env := range envelopes {
		var stmt struct {
			PredicateType string          `json:"predicateType"`
			Predicate     json.RawMessage `json:"predicate"`
		}
		if err := json.Unmarshal(env.Payload, &stmt); err != nil {
			continue
		}
		switch {
		case attestation.IsCollectionType(stmt.PredicateType):
			var coll struct {
				Attestations []struct {
					Type        string          `json:"type"`
					Attestation json.RawMessage `json:"attestation"`
				} `json:"attestations"`
			}
			if err := json.Unmarshal(stmt.Predicate, &coll); err != nil {
				continue
			}
			for _, a := range coll.Attestations {
				canonicalType := attestation.ResolveLegacyType(a.Type)
				if canonicalType != productTreeType && canonicalType != productTreeTypeV04 && canonicalType != materialTreeType {
					continue
				}
				var tree struct {
					MerkleRoot string                   `json:"merkleRoot"`
					TreeSize   uint64                   `json:"treeSize"`
					Inventory  *fileinventory.Reference `json:"inventory"`
					// A POINTER so presence survives the decode (as in
					// material.Attestor's predicate): "leaves": [] is a signed
					// inline commitment to an EMPTY tree, not a missing set,
					// and must never send the bridge to a companion.
					Leaves *[]struct {
						Path       string `json:"path"`
						FileDigest string `json:"fileDigest"`
					} `json:"leaves"`
					// Detached-manifest reference. Read so a leaf-less material
					// predicate can still be bridged when the manifest it names
					// is among the envelopes we were handed.
					Manifest *struct {
						Digest map[string]string `json:"digest"`
					} `json:"manifest"`
					// The producer's SIGNED statement about the reference above.
					// Three-state on purpose (see companionPublished): only an
					// explicit true lets the reference be followed.
					ManifestUploaded *bool `json:"manifestUploaded"`
				}
				kind := string(attestation.ProductRunType)
				if canonicalType == materialTreeType {
					kind = string(attestation.MaterialRunType)
				}
				if err := fileinventory.DecodeParent(a.Attestation, kind, &tree); err == nil && tree.MerkleRoot != "" && tree.TreeSize > 0 {
					tc := treeCommitment{rootHex: tree.MerkleRoot, treeSize: tree.TreeSize}
					switch {
					case tree.Inventory != nil:
						// Share the verifier's scoped, bounded lookup before subject
						// matching; chain hydration cannot discover a multi-file root.
						body, found := inventoryLookup(tree.Inventory.Digest)
						if !found {
							continue
						}
						entries, err := fileinventory.Verify(tree.Inventory, body, kind, tree.MerkleRoot, tree.TreeSize)
						if err != nil {
							continue
						}
						tc.leaves = make(map[string]string, len(entries))
						for _, entry := range entries {
							tc.leaves[entry.Path] = entry.FileDigest
						}
					case tree.Leaves != nil:
						// Inline leaves are present — the authoritative home,
						// even when the array is empty (nothing to bridge, and
						// nothing to go looking for elsewhere).
						tc.leaves = make(map[string]string, len(*tree.Leaves))
						for _, lf := range *tree.Leaves {
							tc.leaves[lf.Path] = lf.FileDigest
						}
					case companionPublished(tree.ManifestUploaded) && tree.Manifest != nil:
						// Leaves are detached AND the producer signed that it
						// published them. Resolve them by the digest THIS
						// signed predicate names, and accept only a manifest
						// that rebuilds to THIS commitment's root. The
						// downstream inline-leaf check re-derives the root once
						// more from the same data, so a manifest gets no more
						// trust here than an inline leaf list would.
						//
						// A predicate that signed manifestUploaded:false (or
						// carries no such key) falls through with no leaves:
						// a companion that happens to match is not evidence
						// against the producer's own statement, so it is never
						// opened. The single-leaf and inclusion-proof paths
						// below are all that remain for such a tree.
						if side, ok := manifests.sidecarFor(tree.Manifest.Digest["sha256"], tree.MerkleRoot); ok {
							tc.leaves = make(map[string]string, len(side.Leaves))
							for _, lf := range side.Leaves {
								tc.leaves[lf.Path] = lf.FileDigest
							}
						}
					}
					commitments = append(commitments, tc)
				}
			}
		case stmt.PredicateType == inclusionproof.Type:
			var p inclusionproof.Attestor
			if err := json.Unmarshal(stmt.Predicate, &p); err != nil {
				continue
			}
			proofs = append(proofs, &p)
		}
	}
	added := map[string]bool{}

	// Single-leaf candidate for Archivista lookup (CRITICAL for `cilock verify
	// <artifact> --enable-archivista` with no local -a envelope): a product
	// collection is indexed in Archivista under its Merkle TREE ROOT, not the
	// primary artifact's plain sha256 — so a search by the file digest alone
	// finds nothing and no commitment ever loads. When the artifact is the SOLE
	// product of a step (treeSize==1) the RFC 6962 root IS the leaf hash, so we
	// reconstruct the candidate root directly from (basename, digest) via the
	// canonical BuildSidecar (the exact producer-side encoding, no drift) and add
	// it as a SEARCH subject BEFORE the commitments check — so the collection can
	// be fetched by its root. This only matches a collection whose committed tree
	// is exactly {basename: digest}; the policy engine still verifies that
	// collection's signature downstream, so adding the candidate grants no trust
	// on its own. A multi-leaf tree has a different root and is unaffected (it
	// still needs a local -a / inclusion proof).
	if artifactPath != "" && artifactDigestHex != "" {
		base := filepath.Base(artifactPath)
		if side, err := inclusionproof.BuildSidecar("product", map[string]string{base: artifactDigestHex}); err == nil && side.MerkleRoot != "" && !added[side.MerkleRoot] {
			added[side.MerkleRoot] = true
			subjects = append(subjects, cryptoutil.DigestSet{{Hash: crypto.SHA256}: side.MerkleRoot})
			log.Debugf("inclusion-proof bridge: added single-leaf candidate tree root %s for artifact %s as an Archivista search subject", side.MerkleRoot, artifactDigestHex)
		}
	}

	if len(commitments) == 0 {
		return subjects
	}

	// Inline-leaf resolution (no sidecar, no inclusion-proof envelope, no
	// artifact path required): product/material v0.3 predicates embed the
	// per-file leaves BY DEFAULT, so a requested artifact digest can be matched
	// to a leaf straight from the collection — the common case for verifying
	// any one file of a multi-file build with nothing but the signed envelope.
	// Before trusting any leaf we reconstruct the tree from the inline leaves
	// via the canonical BuildSidecar (the exact producer encoding — "source" is
	// metadata only and does not affect the root) and REQUIRE the recomputed
	// root to equal the collection's signed root. Fail closed on mismatch,
	// mirroring product/material.VerifyInlineLeaves: this guards against a
	// signer — or a bug — shipping leaves that don't fold to the committed root,
	// which would otherwise let a file be "verified" against attacker-chosen
	// data. Adding the root grants no trust on its own; the matched collection's
	// signature is still checked against the step functionary downstream.
	for i := range commitments {
		c := commitments[i]
		if len(c.leaves) == 0 || added[c.rootHex] {
			continue
		}
		side, err := inclusionproof.BuildSidecar("product", c.leaves)
		if err != nil {
			log.Debugf("inclusion-proof bridge: reconstruct inline leaves for tree %s: %v", c.rootHex, err)
			continue
		}
		if side.MerkleRoot != c.rootHex {
			log.Debugf("inclusion-proof bridge: inline leaves for tree %s reconstruct to %s, not the signed root; ignoring", c.rootHex, side.MerkleRoot)
			continue
		}
		for _, lf := range side.Leaves {
			if requested[lf.FileDigest] {
				added[c.rootHex] = true
				subjects = append(subjects, cryptoutil.DigestSet{{Hash: crypto.SHA256}: c.rootHex})
				log.Debugf("inclusion-proof bridge: artifact %s matched inline leaf %q in product tree %s; added tree root as subject", lf.FileDigest, lf.Path, c.rootHex)
				break
			}
		}
	}

	for _, p := range proofs {
		if !requested[p.FileDigest] || added[p.TreeRoot] {
			continue
		}
		for _, c := range commitments {
			// The proof must reference this committed tree, and the audit
			// path must reconstruct the collection's trusted root using the
			// collection's trusted treeSize.
			if c.rootHex != p.TreeRoot {
				continue
			}
			rootBytes, err := hex.DecodeString(c.rootHex)
			if err != nil {
				continue
			}
			if err := p.Verify(c.treeSize, rootBytes); err != nil {
				log.Debugf("inclusion-proof bridge: %s not provably in tree %s: %v", p.FileDigest, c.rootHex, err)
				continue
			}
			added[p.TreeRoot] = true
			subjects = append(subjects, cryptoutil.DigestSet{{Hash: crypto.SHA256}: c.rootHex})
			log.Debugf("inclusion-proof bridge: artifact %s proven in product tree %s; added tree root as subject", p.FileDigest, c.rootHex)
			break
		}
	}
	return subjects
}
