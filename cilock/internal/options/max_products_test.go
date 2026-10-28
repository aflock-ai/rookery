// jade:ring local
// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

package options

import (
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/product"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func newMaxProductsCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "x", Run: func(*cobra.Command, []string) {}}
	cmd.Flags().Int(MaxProductsFlag, product.DefaultMaxProducts, "")
	return cmd
}

// CILOCK_MAX_PRODUCTS sets the product limit when the flag is not given, so a
// CI lane (or the detection probe) can raise it once without editing every
// command line. The flag wins; a malformed value refuses before the build.
func TestMaxProductsEnvPrecedence(t *testing.T) {
	env := func(v string) func(string) string {
		return func(k string) string {
			if k == product.MaxProductsEnv {
				return v
			}
			return ""
		}
	}

	cmd := newMaxProductsCmd()
	require.NoError(t, cmd.ParseFlags(nil))
	n, set, err := ResolveMaxProductsEnv(cmd, env(""))
	require.NoError(t, err)
	require.False(t, set, "no env and no flag: the attestor's own default applies")
	require.Zero(t, n)

	n, set, err = ResolveMaxProductsEnv(cmd, env("50000"))
	require.NoError(t, err)
	require.True(t, set)
	require.Equal(t, 50000, n)

	n, set, err = ResolveMaxProductsEnv(cmd, env("0"))
	require.NoError(t, err)
	require.True(t, set, "0 is the documented no-limit value, not unset")
	require.Zero(t, n)

	for _, bad := range []string{"lots", "-1", "1e5", "10k"} {
		_, _, err = ResolveMaxProductsEnv(cmd, env(bad))
		require.Error(t, err, bad)
		require.Contains(t, err.Error(), product.MaxProductsEnv)
	}

	cmd = newMaxProductsCmd()
	require.NoError(t, cmd.ParseFlags([]string{"--" + MaxProductsFlag, "20000"}))
	_, set, err = ResolveMaxProductsEnv(cmd, env("50000"))
	require.NoError(t, err)
	require.False(t, set, "the flag wins over the env var")
}
