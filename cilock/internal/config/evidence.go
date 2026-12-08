// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"strconv"
)

// Distribution defaults, overridable with -ldflags -X. These never depend on
// login state, platform selection, or runtime environment variables.
var (
	DefaultEvidenceProfile    = "compact"
	DefaultProductInlineBytes = "131072"
)

// EvidenceDefaults validates the compiled profile and product inline budget.
// Zero forces nonempty product inventories off-envelope; legacy retains the
// library constructors' representation. The budget is portable to 32-bit builds.
func EvidenceDefaults() (compact bool, inlineBytes int, err error) {
	switch DefaultEvidenceProfile {
	case "compact", "compact-chain":
		compact = true
	case "legacy":
	default:
		return false, 0, fmt.Errorf("invalid compiled evidence profile %q (want compact, compact-chain, or legacy)", DefaultEvidenceProfile)
	}
	budget, err := strconv.ParseUint(DefaultProductInlineBytes, 10, 31)
	if err != nil {
		return false, 0, fmt.Errorf("invalid compiled product inline byte budget %q: %w", DefaultProductInlineBytes, err)
	}
	return compact, int(budget), nil
}

// EvidenceRetentionDefaults reports build-time consent to retain material
// details and to upload detached inventories. Attestor data is never thrown away
// by default (Cole, 2026-12-08): both compact profiles retain, inline within the
// budget or as a signed companion, and upload companions when Archivista is
// enabled. compact-chain is kept as an alias of compact. Only legacy keeps both
// off. The result does not enable a network destination; explicit CLI flags
// (--material-manifest=false, --upload-inventories=false) override it.
func EvidenceRetentionDefaults() (retainMaterial bool, uploadInventories bool, err error) {
	if _, _, err := EvidenceDefaults(); err != nil {
		return false, false, err
	}
	compact := DefaultEvidenceProfile != "legacy"
	return compact, compact, nil
}
