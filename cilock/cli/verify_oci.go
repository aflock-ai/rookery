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

package cli

import (
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/aflock-ai/rookery/cilock/internal/ociattach"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/spf13/cobra"
)

// refuseOCIConflicts refuses --oci where it would be silently dropped: an
// explicit empty value (an unset $IMAGE_REF) and --slsa-level, which reads no
// registry evidence, and --offline, which promises no network access.
func refuseOCIConflicts(cmd *cobra.Command, vo options.VerifyOptions) error {
	if !cmd.Flags().Changed("oci") {
		return nil
	}
	if strings.TrimSpace(vo.OCIRef) == "" {
		return fmt.Errorf("--oci was given an empty reference; pass <registry>/<repo>@sha256:<hex>")
	}
	if vo.Offline {
		return fmt.Errorf("--oci reads the registry, and --offline promises no network access; to verify against a registry without the platform, pass --platform-url \"\" instead")
	}
	if cmd.Flags().Changed("slsa-level") {
		return fmt.Errorf("--oci cannot be combined with --slsa-level: the SLSA level check does not read registry evidence")
	}
	return nil
}

// namedArtifacts is every artifact the operator pointed at (file, directory,
// image), algorithm-qualified. Each must be bound by a passed step.
func namedArtifacts(fileHex, dirDigest, ociBinding string) []string {
	var out []string
	if fileHex != "" {
		out = append(out, "sha256:"+fileHex)
	}
	for _, d := range []string{dirDigest, ociBinding} {
		if d != "" {
			out = append(out, d)
		}
	}
	return out
}

// ociSubject parses --oci. The image digest is a subject the verify seeds its
// search with and, like a file named with -f, one a passed step must bind
// (docs/design/cilock-oci-attach.md section 5).
func ociSubject(ref string) (name.Digest, cryptoutil.DigestSet, error) {
	d, err := ociattach.ParseDigestRef(ref)
	if err != nil {
		return name.Digest{}, nil, fmt.Errorf("--oci: %w", err)
	}
	h, err := v1.NewHash(d.DigestStr())
	if err != nil {
		return name.Digest{}, nil, fmt.Errorf("--oci %q: %w", ref, err)
	}
	return d, cryptoutil.DigestSet{{Hash: crypto.SHA256}: h.Hex}, nil
}

// loadOCIEvidence reads the attestations attached to d into src: its Sigstore
// bundle referrers and its cosign sha256-<hex>.att tag, the same reads cilock
// download makes. Registry content is untrusted. ociattach keeps only
// manifests and statements that name d and refuses a paged or over-cap
// listing; signatures, functionaries and rego are the policy engine's, as for
// any -a file. An image with nothing attached is an error, never an empty
// evidence set.
func loadOCIEvidence(ctx context.Context, d name.Digest, src *source.MemorySource) ([]dsse.Envelope, error) {
	reg := ociRegistryCtx(ctx)
	envs, err := ociattach.Fetch(d, "", reg)
	if err != nil {
		return nil, fmt.Errorf("--oci: read the bundle referrers of %s: %w", d, err)
	}
	att, err := ociattach.FetchCosignAtt(d, "", reg)
	if err != nil {
		return nil, fmt.Errorf("--oci: read the cosign .att tag of %s: %w", d, err)
	}
	envs = appendNew(envs, att)
	if len(envs) == 0 {
		return nil, fmt.Errorf("--oci: %s has no attached attestations (attach them with `cilock attach`)", d)
	}
	for _, env := range envs {
		raw, err := json.Marshal(env)
		if err != nil {
			return nil, err
		}
		ref := fmt.Sprintf("oci://%s#sha256:%x", d, sha256.Sum256(raw))
		if err := src.LoadEnvelope(ref, env); err != nil {
			return nil, fmt.Errorf("--oci: load %s: %w", ref, err)
		}
	}
	return envs, nil
}
