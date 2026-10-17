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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/cilock/internal/ociattach"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/spf13/cobra"
)

// ociRegistry: credentials come from the docker keychain
// (~/.docker/config.json, its credential helpers, podman's auth.json), as
// for `docker pull` (docs/design/cilock-oci-attach.md §6).
func ociRegistry(cmd *cobra.Command) ociattach.Registry {
	return ociattach.Registry{Options: []remote.Option{
		remote.WithContext(cmd.Context()),
		remote.WithAuthFromKeychain(authn.DefaultKeychain),
		remote.WithUserAgent("cilock"),
	}}
}

// AttachCmd is `cilock attach`: write signed envelopes to an image as
// Sigstore bundle referrers.
func AttachCmd() *cobra.Command {
	var envelopes []string
	var replace bool
	cmd := &cobra.Command{
		Use:   "attach <repo>@sha256:<hex> --envelope FILE [--envelope FILE...]",
		Short: "Attach signed attestations to an OCI image as Sigstore bundle referrers",
		Long: `Attach signed attestations to an OCI image.

Each envelope is written as one OCI 1.1 referrer of the image, holding a
Sigstore bundle (v0.3). The bundle keeps the envelope's RFC 3161 timestamp in
its standard field, so cosign verify-attestation --new-bundle-format and
Kyverno verifyImages with type: SigstoreBundle read it, and cilock download
gives the envelope back with the timestamp.

The image must be named by digest, and each envelope's in-toto statement
must name that digest as a subject.

--replace is for re-verifying. Kyverno denies an image if any attached summary
fails its conditions, so the new verdict must replace the old one. Once the new
referrer is listed, --replace deletes the image's SLSA verification summaries
whose signed timeVerified is strictly older than this one's. Newer or equal
ones stay, so a slower job holding an older verdict can never remove a newer
one. It needs a VSA with a timeVerified no more than 5 minutes ahead of this
host's clock.

attach never removes anything else. A write that errors, times out or cannot
be read back is left in place and the command exits non-zero. Exit 0 is the only
result that means the image was re-verified; on any other exit, retry the same
envelope (the manifest is the same digest, so it is idempotent).

Credentials come from the docker keychain, as for docker pull.`,
		Example:       `  cilock attach registry.example.com/app@sha256:3f0a9c1e7b2d4a5f8e6c0b1d2a3f4e5d6c7b8a9f0e1d2c3b4a5f6e7d8c9b0a1f --envelope vsa.json --replace`, // gitleaks:allow (example digest)
		Args:          cobra.ExactArgs(1),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(envelopes) == 0 {
				return errors.New("attach needs at least one --envelope")
			}
			d, err := ociattach.ParseDigestRef(args[0])
			if err != nil {
				return err
			}
			for _, path := range envelopes {
				raw, err := os.ReadFile(path) //nolint:gosec // operator-named input file
				if err != nil {
					return err
				}
				var env dsse.Envelope
				if err := json.Unmarshal(raw, &env); err != nil {
					return fmt.Errorf("%s: not a DSSE envelope: %w", path, err)
				}
				h, err := ociattach.Attach(d, env, replace, ociRegistry(cmd))
				if err != nil {
					return fmt.Errorf("%s: %w", path, err)
				}
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "attached %s as %s\n", path, d.Context().Digest(h.String())); err != nil {
					return err
				}
			}
			return nil
		},
	}
	cmd.Flags().StringArrayVar(&envelopes, "envelope", nil, "signed DSSE envelope to attach (repeatable)")
	cmd.Flags().BoolVar(&replace, "replace", false, "after the new one is listed, delete the image's older VSAs (by signed timeVerified)")
	return cmd
}

// DownloadCmd is `cilock download`: read an image's bundle referrers back
// as cilock envelopes.
func DownloadCmd() *cobra.Command {
	var predicateType, outdir string
	cmd := &cobra.Command{
		Use:   "download <repo>@sha256:<hex>",
		Short: "Download the attestations attached to an OCI image",
		Long: `Download the attestations cilock attach wrote to an OCI image.

Each Sigstore bundle referrer becomes a DSSE envelope again, with its RFC 3161
timestamp, ready for cilock verify. Without --outdir the envelopes go to
stdout, one per line. With --outdir each goes to <sha256 of the envelope>.json.

A referrer that does not name the image as its subject, that is not a single
bundle, or whose statement does not name the image digest stops the download.`,
		Example:       `  cilock download registry.example.com/app@sha256:3f0a9c1e7b2d4a5f8e6c0b1d2a3f4e5d6c7b8a9f0e1d2c3b4a5f6e7d8c9b0a1f --predicate-type https://slsa.dev/verification_summary/v1 --outdir evidence`, // gitleaks:allow (example digest)
		Args:          cobra.ExactArgs(1),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			d, err := ociattach.ParseDigestRef(args[0])
			if err != nil {
				return err
			}
			envs, err := ociattach.Fetch(d, predicateType, ociRegistry(cmd))
			if err != nil {
				return err
			}
			if len(envs) == 0 {
				if predicateType != "" {
					return fmt.Errorf("%s has no attached attestation with predicate type %s", d, predicateType)
				}
				return fmt.Errorf("%s has no attached attestations", d)
			}
			return writeEnvelopes(cmd, envs, outdir)
		},
	}
	cmd.Flags().StringVar(&predicateType, "predicate-type", "", "only attestations whose signed statement has this predicate type")
	cmd.Flags().StringVar(&outdir, "outdir", "", "write each envelope to a file in this directory instead of stdout")
	return cmd
}

// writeEnvelopes writes each envelope as one line of stdout, or with outdir
// as <sha256 of the envelope>.json in that directory.
func writeEnvelopes(cmd *cobra.Command, envs []dsse.Envelope, outdir string) error {
	for _, env := range envs {
		raw, err := json.Marshal(env)
		if err != nil {
			return err
		}
		if outdir == "" {
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), string(raw)); err != nil {
				return err
			}
			continue
		}
		sum := sha256.Sum256(raw)
		path := filepath.Join(outdir, hex.EncodeToString(sum[:])+".json")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(cmd.ErrOrStderr(), "wrote", path); err != nil {
			return err
		}
	}
	return nil
}
