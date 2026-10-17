// Copyright 2025 The Aflock Authors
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

package options //nolint:dupl // structurally similar to verifiers.go by design

import (
	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/aflock-ai/rookery/attestation/signer"
	"github.com/aflock-ai/rookery/attestation/signer/kms"
	"github.com/spf13/cobra"
)

type SignerOptions map[string][]func(signer.SignerProvider) (signer.SignerProvider, error)

func (so *SignerOptions) AddFlags(cmd *cobra.Command) {
	signerRegistrations := signer.RegistryEntries()
	*so = addFlagsFromRegistry("signer", withoutUnlinkedKMS(signerRegistrations), cmd)
}

// withoutUnlinkedKMS drops the kms entry from a signer or verifier registry
// when the binary links no KMS backend. The kms provider registers in every
// build (attestation/signer/kms init), but a ref resolves only through a
// backend registered with kms.AddProvider, so with none linked every
// --signer-kms-* / --verifier-kms-* value fails at signing time with "no kms
// provider found". Without the flags it fails at parse time instead (#13282).
// Backends register in init(), before cobra builds flags, so this sees the
// final set.
func withoutUnlinkedKMS[T any](entries []registry.Entry[T]) []registry.Entry[T] {
	if len(kms.ProviderOptions()) > 0 {
		return entries
	}
	kept := make([]registry.Entry[T], 0, len(entries))
	for _, e := range entries {
		if e.Name != "kms" {
			kept = append(kept, e)
		}
	}
	return kept
}

type KMSSignerProviderOptions map[string][]func(signer.SignerProvider) (signer.SignerProvider, error)

func (ko *KMSSignerProviderOptions) AddFlags(cmd *cobra.Command) {
	kmsProviderOpts := kms.ProviderOptions()
	for k := range kmsProviderOpts {
		if kmsProviderOpts[k] != nil {
			*ko = addFlags("signer", kmsProviderOpts[k].ProviderName(), kmsProviderOpts[k].Init(), *ko, cmd)
		}
	}
}
