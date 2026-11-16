// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

package attestation

// The "Large builds" guide (site/docs/guides/large-builds.md) documents every
// size limit cilock applies, its env var, flag and default, and what happens
// on overflow. Every message cilock prints about one of those limits links the
// section that limit lives in, so these anchors are part of the contract: a
// test in cilock/cli asserts each limit message carries its anchor, and the
// guide's headings must keep producing them.
const (
	LargeBuildsDoc = "https://docs.cilock.dev/guides/large-builds"

	// LargeBuildsProductsAnchor is the product count limit's section.
	LargeBuildsProductsAnchor = LargeBuildsDoc + "#product-count-limit"
	// LargeBuildsAttestationSizeAnchor is the statement size limit's section.
	LargeBuildsAttestationSizeAnchor = LargeBuildsDoc + "#attestation-size-limit"
	// LargeBuildsCeilingsAnchor is the section on the ceilings no setting
	// raises (file inventory entries and size, trace companion size).
	LargeBuildsCeilingsAnchor = LargeBuildsDoc + "#ceilings-that-are-not-configurable"
)
