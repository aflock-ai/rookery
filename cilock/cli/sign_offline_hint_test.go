// jade:ring local

// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/aflock-ai/rookery/attestation/signer"
	"github.com/aflock-ai/rookery/attestation/signer/kms"
	"github.com/stretchr/testify/require"
)

var signerFlagInHint = regexp.MustCompile(`--signer-([a-z0-9]+)-`)

// TestSignOfflineHintNamesOnlyLinkedSigners: the --offline refusal tells the
// operator which local signer to pass. Every --signer-<provider>-* it names
// must be a provider this binary registered, or the operator follows the hint
// into "unknown flag". kms is a registered provider in every build (keyloader
// links it), but with no KMS backend linked every kms ref fails with "no kms
// provider found", so the hint must not name it then either. The default
// cilock links no vault or spiffe signer; the hint used to name both.
func TestSignOfflineHintNamesOnlyLinkedSigners(t *testing.T) {
	registered := map[string]bool{}
	for _, e := range signer.RegistryEntries() {
		registered[e.Name] = true
	}
	require.Empty(t, kms.SupportedProviders(), "this test assumes the cli test binary links no KMS backend")

	dir := t.TempDir()
	in := filepath.Join(dir, "policy.json")
	require.NoError(t, os.WriteFile(in, []byte(validRawPolicy), 0o600))
	err := executeCmd("sign", "--offline", "-f", in, "-o", filepath.Join(dir, "out.json"))
	require.Error(t, err)
	msg := err.Error()
	require.Contains(t, msg, "--offline needs a local signer")
	require.Contains(t, msg, "-k/--signer-file-key-path", "file is linked, so the hint leads with -k")

	var wrong []string
	for _, m := range signerFlagInHint.FindAllStringSubmatch(msg, -1) {
		name := m[1]
		switch {
		case !registered[name]:
			wrong = append(wrong, name+" (not registered in this binary)")
		case name == signerProviderFulcio:
			wrong = append(wrong, name+" (the keyless path --offline opts out of)")
		case name == "kms":
			wrong = append(wrong, name+" (no KMS backend linked; every ref fails with \"no kms provider found\")")
		}
	}
	require.Emptyf(t, wrong, "hint suggests signers this binary cannot use: %s", msg)
}

// TestLocalSignerHint covers the builds the cli test binary is not: one that
// links a KMS backend (then kms is suggested), one that links vault and
// spiffe, and one that links no local signer at all.
func TestLocalSignerHint(t *testing.T) {
	cases := []struct {
		name        string
		providers   []string
		kmsBackends int
		want        string
	}{
		{"default build", []string{"file", "fulcio", "kms", "piv"}, 0,
			"pass -k/--signer-file-key-path <key> (or a --signer-piv-* provider)"},
		{"kms backend linked", []string{"file", "fulcio", "kms"}, 1,
			"pass -k/--signer-file-key-path <key> (or a --signer-kms-* provider)"},
		{"builder preset", []string{"vault", "spiffe", "kms", "file", "fulcio", "piv"}, 3,
			"pass -k/--signer-file-key-path <key> (or a --signer-kms-*/--signer-piv-*/--signer-spiffe-*/--signer-vault-* provider)"},
		{"file only", []string{"fulcio", "file"}, 0,
			"pass -k/--signer-file-key-path <key>"},
		{"no file key", []string{"fulcio", "piv"}, 0,
			"pass a --signer-piv-* provider"},
		{"no local signer", []string{"fulcio", "kms"}, 0,
			"this cilock build links no local signer"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, localSignerHint(tc.providers, tc.kmsBackends))
		})
	}
}
