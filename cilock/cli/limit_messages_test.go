// jade:ring local
// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"crypto"
	"fmt"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/workflow"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/aflock-ai/rookery/plugins/attestors/product"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

// Every message cilock prints about a size limit (an overflow gap, a refusal,
// a warning, a malformed setting) must name the setting to change as BOTH its
// env var and its flag, and link the "Large builds" section for that limit. A
// bare limit error sends the operator hunting; this table is the ratchet that
// keeps a future limit from shipping one. Add every new limit message here.
func TestEveryLimitMessageNamesEnvFlagAndDoc(t *testing.T) {
	type limitMsg struct {
		name, msg, env, flag, anchor string
	}
	var msgs []limitMsg

	sizeMsg := formatStatementTooLarge(&workflow.StatementTooLargeError{
		PredicateType: attestation.CollectionType,
		Bytes:         18_641_965,
		Limit:         4 << 20,
		Contributors:  []workflow.StatementContributor{{Type: product.Type, Bytes: 18_000_000}},
	}).Error()
	msgs = append(msgs, limitMsg{"statement too large", sizeMsg,
		options.MaxAttestationBytesEnv, "--" + options.MaxAttestationBytesFlag, attestation.LargeBuildsAttestationSizeAnchor})

	sizeCmd := func(args ...string) *cobra.Command {
		var v options.ByteSize
		cmd := &cobra.Command{Use: "x", Run: func(*cobra.Command, []string) {}}
		options.AddMaxAttestationBytesFlag(cmd, &v)
		require.NoError(t, cmd.ParseFlags(args))
		return cmd
	}
	_, err := options.ResolveMaxAttestationBytes(sizeCmd(), 0, func(string) string { return "lots" }, &bytes.Buffer{})
	require.Error(t, err)
	msgs = append(msgs, limitMsg{"malformed size env", err.Error(),
		options.MaxAttestationBytesEnv, "--" + options.MaxAttestationBytesFlag, attestation.LargeBuildsAttestationSizeAnchor})

	var warn bytes.Buffer
	_, err = options.ResolveMaxAttestationBytes(sizeCmd("--"+options.MaxAttestationBytesFlag, "0"), 0, func(string) string { return "" }, &warn)
	require.NoError(t, err)
	msgs = append(msgs, limitMsg{"size limit disabled", warn.String(),
		options.MaxAttestationBytesEnv, "--" + options.MaxAttestationBytesFlag, attestation.LargeBuildsAttestationSizeAnchor})

	prodCmd := &cobra.Command{Use: "x", Run: func(*cobra.Command, []string) {}}
	prodCmd.Flags().Int(options.MaxProductsFlag, product.DefaultMaxProducts, "")
	require.NoError(t, prodCmd.ParseFlags(nil))
	_, _, err = options.ResolveMaxProductsEnv(prodCmd, func(string) string { return "lots" })
	require.Error(t, err)
	msgs = append(msgs, limitMsg{"malformed product env", err.Error(),
		product.MaxProductsEnv, "--" + options.MaxProductsFlag, attestation.LargeBuildsProductsAnchor})

	for _, compact := range []bool{true, false} {
		opts := []product.Option{product.WithMaxProducts(10)}
		if compact {
			opts = append(opts, product.WithCompactInventory(0))
		}
		a := product.New(opts...)
		products := map[string]attestation.Product{}
		for i := range 25 {
			products[fmt.Sprintf("node_modules/f%d", i)] = attestation.Product{
				Digest: cryptoutil.DigestSet{{Hash: crypto.SHA256}: fmt.Sprintf("%064x", i+1)},
			}
		}
		product.SetProductsForTesting(a, products)
		var msg string
		if err := product.BuildTreeForTesting(a); compact {
			require.NoError(t, err, "over the product limit a compact run must not fail (#15872)")
			msg = a.LimitWarning()
		} else {
			require.Error(t, err, "a legacy run still refuses rather than sign a truncated product set")
			msg = err.Error()
		}
		msgs = append(msgs, limitMsg{fmt.Sprintf("products over limit (compact=%v)", compact), msg,
			product.MaxProductsEnv, "--" + options.MaxProductsFlag, attestation.LargeBuildsProductsAnchor})
	}

	for _, m := range msgs {
		require.NotEmpty(t, m.msg, m.name)
		for _, want := range []string{m.env, m.flag, m.anchor} {
			if !strings.Contains(m.msg, want) {
				t.Errorf("%s: a limit message must contain %q so the operator knows what to change and where to read about it; got:\n%s",
					m.name, want, m.msg)
			}
		}
	}
}
