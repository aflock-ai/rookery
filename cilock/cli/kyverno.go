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
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/cilock/internal/actionsjson"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/spf13/cobra"
)

// KyvernoCmd is `cilock kyverno`: helpers for Kyverno admission of images that
// carry cilock VSAs. Design: docs/design/planned/admission-integrations.md §9.
func KyvernoCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:               "kyverno",
		Short:             "Kyverno admission for images that carry VSAs: explain a decision, render a policy",
		DisableAutoGenTag: true,
		SilenceErrors:     true,
	}
	cmd.AddCommand(kyvernoExplainCmd(), kyvernoPolicyCmd())
	return cmd
}

type kyvernoExplainOptions struct {
	keyFiles     []string
	maxAge       time.Duration
	format       string
	policyDigest string
}

func kyvernoExplainCmd() *cobra.Command {
	var o kyvernoExplainOptions
	cmd := &cobra.Command{
		Use:   "explain <image@sha256:digest>",
		Short: "Say in plain words why Kyverno would admit or deny an image",
		Long: "explain lists the image's referrers, decodes each attached Sigstore bundle, and checks it the way the " +
			"integrations-catalog Kyverno policy does (type SigstoreBundle, a static key, PASSED, timeVerified within " +
			"--max-age). It tells apart what Kyverno reports with one message: no VSA attached, a VSA signed by an " +
			"unknown key, a FAILED VSA, a VSA that is too old, and more than 50 referrers. Exit 0: would admit; 1: " +
			"would deny; 2: the registry or a bundle could not be read.",
		Example: "  cilock kyverno explain registry.example.com/acme/app@sha256:... --keys judge-vsa-keys.pem",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runKyvernoExplain(cmd, args[0], o)
		},
	}
	cmd.Flags().StringArrayVar(&o.keyFiles, "keys", nil, "PEM file of public keys the policy trusts (repeatable; a file may hold several keys)")
	cmd.Flags().DurationVar(&o.maxAge, "max-age", 720*time.Hour, "the policy's freshness window for timeVerified; 0 for a policy with none (platform Enforce)")
	cmd.Flags().StringVar(&o.policyDigest, "policy-digest", "", "the policy's pinned policy.digest.sha256, if it pins one")
	cmd.Flags().StringVar(&o.format, "format", formatText, "output format: text or json")
	return cmd
}

func (o kyvernoExplainOptions) validate() error {
	switch {
	case len(o.keyFiles) == 0:
		return errors.New("--keys is required: the PEM public keys the Kyverno policy trusts")
	case o.format != formatText && o.format != flagJSON:
		return fmt.Errorf("--format must be text or json, got %q", o.format)
	case o.policyDigest != "" && !isSHA256Hex(o.policyDigest):
		return fmt.Errorf("--policy-digest must be 64 lowercase hex characters, got %q", o.policyDigest)
	case o.maxAge < 0:
		return errors.New("--max-age must not be negative (0 means no freshness condition)")
	}
	return nil
}

func runKyvernoExplain(cmd *cobra.Command, image string, o kyvernoExplainOptions) error {
	if err := o.validate(); err != nil {
		return err
	}
	verifiers, err := loadVerifierPEMs(o.keyFiles)
	if err != nil {
		return err
	}
	d, err := name.NewDigest(image)
	if err != nil {
		return fmt.Errorf("the image must be named by digest (repo@sha256:...): %w", err)
	}
	cmd.SilenceUsage = true
	refs, bundles, err := registryReferrers{ctx: cmd.Context()}.read(d)
	if err != nil {
		// Exit 2, the same split `cilock verify` makes: an unreadable
		// registry is never reported as "no VSA".
		return &VerifyExitError{Code: ExitError, Err: fmt.Errorf("could not read the image's referrers, so nothing is known about its VSAs: %w", err)}
	}
	ex := explainKyverno(d.DigestStr(), refs, bundles, verifiers, o.policyDigest, o.maxAge, time.Now())
	if err := printKyvernoExplanation(cmd.OutOrStdout(), ex, o.format); err != nil {
		return err
	}
	if ex.Admit {
		return nil
	}
	code := ExitDenied
	if ex.Incomplete {
		code = ExitError
	}
	return &VerifyExitError{Code: code, Err: errors.New(ex.Reason)}
}

func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func printKyvernoExplanation(w io.Writer, ex kyvernoExplanation, format string) error {
	if format == flagJSON {
		enc := json.NewEncoder(actionsjson.NewWriter(w))
		enc.SetIndent("", "  ")
		return enc.Encode(ex)
	}
	var b strings.Builder
	_, _ = fmt.Fprintf(&b, "image:     %s\nroute:     %s\nreferrers: %d (Kyverno limit %d)\nbundles:   %d\n", ex.Image, ex.Route, ex.Referrers, kyvernoReferrerLimit, len(ex.Bundles))
	for _, f := range ex.Bundles {
		switch {
		case f.Verified && f.Problem != "":
			_, _ = fmt.Fprintf(&b, "  %s  trusted key, but %s\n", f.Referrer, f.Problem)
		case f.Verified:
			_, _ = fmt.Fprintf(&b, "  %s  %s  verified %s  trusted key\n", f.Referrer, f.Result, f.TimeVerified.UTC().Format(time.RFC3339))
		default:
			_, _ = fmt.Fprintf(&b, "  %s  ignored by Kyverno: %s\n", f.Referrer, f.Problem)
		}
	}
	verdict := "would deny"
	if ex.Admit {
		verdict = "would admit"
	}
	_, _ = fmt.Fprintf(&b, "%s: %s\n", verdict, ex.Reason)
	_, err := io.WriteString(w, b.String())
	return err
}

// loadVerifierPEMs reads every PUBLIC KEY block from each file. A file with no
// key, or a block that is not a key, is an error rather than a smaller set.
func loadVerifierPEMs(paths []string) ([]cryptoutil.Verifier, error) {
	var out []cryptoutil.Verifier
	for _, p := range paths {
		raw, err := os.ReadFile(p) // #nosec G304 -- the operator names the key file
		if err != nil {
			return nil, fmt.Errorf("read --keys %s: %w", p, err)
		}
		blocks, err := splitPEMBlocks(raw)
		if err != nil {
			return nil, fmt.Errorf("--keys %s: %w", p, err)
		}
		if len(blocks) == 0 {
			return nil, fmt.Errorf("--keys %s holds no PEM public key", p)
		}
		for i, b := range blocks {
			v, err := cryptoutil.NewVerifierFromReader(bytes.NewReader(b))
			if err != nil {
				return nil, fmt.Errorf("--keys %s block %d: %w", p, i+1, err)
			}
			out = append(out, v)
		}
	}
	return out, nil
}

// splitPEMBlocks returns every PEM block in raw, re-encoded, and refuses a file
// with any block it cannot decode whole. pem.Decode skips a malformed block and
// carries on to the next, so the check counts BEGIN markers rather than
// trusting the loop: one that did not decode means a key was dropped, and a
// smaller trust set can turn deny into admit (Codex, #13447).
func splitPEMBlocks(raw []byte) ([][]byte, error) {
	var out [][]byte
	rest := raw
	for {
		block, r := pem.Decode(rest)
		if block == nil {
			break
		}
		out = append(out, pem.EncodeToMemory(block))
		rest = r
	}
	if begins := bytes.Count(raw, []byte("-----BEGIN ")); begins != len(out) {
		return nil, fmt.Errorf("holds an incomplete or malformed PEM block (%d BEGIN markers, %d whole blocks)", begins, len(out))
	}
	return out, nil
}

// registryReferrers reads referrers with go-containerregistry, using the
// docker keychain. The ociattach package (lane atr, not on main yet) will
// export Referrers/FetchOne with the same contract; this adapter is replaced
// by it when it lands, so route detection lives in one place.
type registryReferrers struct {
	ctx context.Context
}

func (r registryReferrers) read(d name.Digest) ([]referrer, []fetchedBundle, error) {
	// The docker keychain, through ociattach's transport, so the credential
	// guard sees every request (#25004).
	opts := ociRegistryCtx(r.ctx).RemoteOptions()
	idx, err := remote.Referrers(d, opts...)
	if err != nil {
		return nil, nil, err
	}
	m, err := idx.IndexManifest()
	if err != nil {
		return nil, nil, err
	}
	refs := make([]referrer, 0, len(m.Manifests))
	for _, desc := range m.Manifests {
		refs = append(refs, referrer{Digest: desc.Digest.String(), ArtifactType: desc.ArtifactType})
	}
	// Kyverno counts every referrer before it reads a bundle and denies past
	// the limit, so no bundle is downloaded for an image already over it.
	if len(refs) > kyvernoReferrerLimit {
		return refs, nil, nil
	}
	var bundles []fetchedBundle
	for _, desc := range m.Manifests {
		if !strings.HasPrefix(desc.ArtifactType, kyvernoBundlePrefix) {
			continue
		}
		bundles = append(bundles, fetchBundle(d, desc.Digest.String(), opts))
	}
	return refs, bundles, nil
}

// fetchBundle reads the one layer of a bundle referrer manifest.
func fetchBundle(d name.Digest, manifest string, opts []remote.Option) fetchedBundle {
	fb := fetchedBundle{Digest: manifest}
	ref := d.Context().Digest(manifest)
	img, err := remote.Image(ref, opts...)
	if err != nil {
		fb.Err = err
		return fb
	}
	layers, err := img.Layers()
	if err != nil || len(layers) != 1 {
		fb.Err = fmt.Errorf("bundle manifest has %d layers, want 1 (%v)", len(layers), err)
		return fb
	}
	rc, err := layers[0].Uncompressed()
	if err != nil {
		fb.Err = err
		return fb
	}
	defer func() { _ = rc.Close() }()
	fb.Bytes, fb.Err = readBundleLayer(rc)
	return fb
}

// maxBundleBytes is Kyverno's 10 MB bundle cap (sigstore.go:28).
const maxBundleBytes = 10 << 20

// readBundleLayer reads a bundle layer whole, and refuses one over the cap
// rather than returning its first maxBundleBytes: a truncated prefix can still
// be a valid, signed bundle (Codex, #13447).
func readBundleLayer(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxBundleBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxBundleBytes {
		return nil, fmt.Errorf("bundle layer is over the %d-byte cap Kyverno reads", maxBundleBytes)
	}
	return b, nil
}
