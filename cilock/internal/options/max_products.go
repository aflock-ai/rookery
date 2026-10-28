// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

package options

import (
	"fmt"
	"strconv"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/aflock-ai/rookery/plugins/attestors/product"
	"github.com/spf13/cobra"
)

// MaxProductsFlag is the product attestor's count limit flag, derived the way
// the CLI registers it so a message can never name a spelling the parser
// rejects (#9230).
var MaxProductsFlag = registry.AttestorFlagName(product.Name, "max-products")

// ResolveMaxProductsEnv applies CILOCK_MAX_PRODUCTS when the flag was not
// given: flag > env > product.DefaultMaxProducts. set reports whether the env
// supplied the value (0 = no limit). A malformed value is an error rather than
// a silent fall-through, resolved before the build so it cannot waste one.
//
// env is os.Getenv in production, passed in so the precedence is testable. It
// is the same choice ResolveMaxAttestationBytes documents: the Viper-only rule
// is judge-api's (forbidigo in judge-api/.golangci.yml), and cilock, a
// separately distributed CLI, imports Viper nowhere and reads its environment
// through os.Getenv throughout.
func ResolveMaxProductsEnv(cmd *cobra.Command, env func(string) string) (n int, set bool, err error) {
	if f := cmd.Flags().Lookup(MaxProductsFlag); f != nil && f.Changed {
		return 0, false, nil
	}
	raw := env(product.MaxProductsEnv)
	if raw == "" {
		return 0, false, nil
	}
	v, err := strconv.ParseUint(raw, 10, 31)
	if err != nil {
		return 0, false, fmt.Errorf("%s=%q: want a whole number of products (it sets --%s when the flag is not given; default %d, 0 = no limit; see %s)",
			product.MaxProductsEnv, raw, MaxProductsFlag, product.DefaultMaxProducts, attestation.LargeBuildsProductsAnchor)
	}
	return int(v), true, nil
}
