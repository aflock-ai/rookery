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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/cilock/internal/actionsjson"
	"github.com/aflock-ai/rookery/cilock/internal/jfrogevd"
	"github.com/aflock-ai/rookery/cilock/internal/ociattach"
	"github.com/aflock-ai/rookery/cilock/internal/ocibundle"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/spf13/cobra"
)

// ociRegistry: credentials come from the docker keychain
// (~/.docker/config.json, its credential helpers, podman's auth.json), as
// for `docker pull` (docs/design/cilock-oci-attach.md §6).
func ociRegistry(cmd *cobra.Command) ociattach.Registry {
	return ociRegistryCtx(cmd.Context())
}

// ociRegistryCtx is ociRegistry for a caller that holds only a context.
func ociRegistryCtx(ctx context.Context) ociattach.Registry {
	return ociattach.Registry{Options: []remote.Option{
		remote.WithContext(ctx),
		remote.WithAuthFromKeychain(authn.DefaultKeychain),
		remote.WithUserAgent("cilock"),
	}}
}

const attachLong = `Attach signed attestations to an OCI image.

--to picks where they go:

  auto        the default: referrers when the registry serves the OCI
              referrers API, otherwise cosign-att. Also every route that
              already holds a statement of the same type about the image, so a
              newer verdict lands wherever an older one can be read.
  referrers   one OCI 1.1 referrer per envelope, holding a Sigstore bundle
              (v0.3) with the RFC 3161 timestamp in its standard field. Read by
              Kyverno verifyImages type: SigstoreBundle, cosign
              verify-attestation --new-bundle-format and cilock download.
  cosign-att  the envelope file byte for byte as a layer of the image tagged
              sha256-<hex>.att, the layout cosign attest writes. Read by Kyverno
              type: Cosign and cosign verify-attestation. A compatibility
              layout on a mutable tag: safe only with one writer per image at a
              time, and a write that sees another writer exits non-zero with
              "concurrent attach detected; re-run".
  jfrog-evidence
              the envelope as JFrog Evidence on the image's manifest.json in
              Artifactory (Enterprise+). JFrog-specific: Kyverno does not read
              it. JFrog looks the signature's keyid up as a trusted-key alias
              and refuses an unknown one, so register the key first (cilock
              attach jfrog-key register). Credentials: $JFROG_ACCESS_TOKEN with
              --jfrog-url or $JFROG_URL, else the jf CLI's server at that URL,
              else its default server. The token goes only to the platform's
              host and any --jfrog-registry host.
  all         auto, then jfrog-evidence.

An explicit --to never falls back. The route used, and why, is printed for
each envelope, so the matching Kyverno policy type can be chosen.

The image must be named by digest, and each envelope's in-toto statement
must name that digest as a subject.

--replace is for re-verifying. Kyverno denies an image if any attached summary
fails its conditions, so the new verdict must replace the old one. Once the new
one is attached, --replace removes the image's SLSA verification summaries
whose signed timeVerified is strictly older than this one's. Newer or equal
ones stay, so a slower job holding an older verdict can never remove a newer
one. It needs a VSA with a timeVerified no more than 5 minutes ahead of this
host's clock and, when the envelope carries RFC 3161 timestamps, no later
than their genTime (to the second) and no more than 5 minutes before it. A
listed VSA that fails that check is removed only by one the authority
timestamped after it.

attach never removes anything else. A write that errors, times out or cannot
be read back is left in place and the command exits non-zero. Exit 0 is the only
result that means the image was re-verified; on any other exit, retry the same
envelope (the manifest is the same digest, so it is idempotent).

A Sigstore bundle carries the signing certificate but no intermediates. A
self-signed root among them is left out, since no verifier may take a root
from the envelope. Any other intermediate is refused unless --trust-bundle
names a PEM file that holds it byte for byte: the CA certificates the verifier
will be given (for the hosted platform, discovery's signing.trust_bundle_pem).
Only then is it left out, because the verifier can still build the chain.

Credentials come from the docker keychain, as for docker pull.`

// AttachCmd is `cilock attach`: write signed envelopes to an image, as
// Sigstore bundle referrers by default (docs/design/cilock-oci-attach.md, 8d).
func AttachCmd() *cobra.Command {
	var envelopes []string
	var replace bool
	var to, output, trustBundle string
	var jf jfrogFlags
	var trust replaceTrustFlags
	cmd := &cobra.Command{
		Use:   "attach <repo>@sha256:<hex> --envelope FILE [--envelope FILE...]",
		Short: "Attach signed attestations to an OCI image",
		Long:  attachLong,
		Example: `  cilock attach registry.example.com/app@sha256:3f0a9c1e7b2d4a5f8e6c0b1d2a3f4e5d6c7b8a9f0e1d2c3b4a5f6e7d8c9b0a1f --envelope vsa.json --replace
  cilock attach registry.example.com/app@sha256:3f0a9c1e7b2d4a5f8e6c0b1d2a3f4e5d6c7b8a9f0e1d2c3b4a5f6e7d8c9b0a1f --envelope vsa.json --to cosign-att --format json`, // gitleaks:allow (example digest)
		Args:          cobra.ExactArgs(1),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkAttachFlags(envelopes, to, output); err != nil {
				return err
			}
			d, err := ociattach.ParseDigestRef(args[0])
			if err != nil {
				return err
			}
			tb, err := readTrustBundle(trustBundle)
			if err != nil {
				return err
			}
			reg := ociRegistry(cmd)
			if replace {
				if reg.Trust, err = trust.resolve(cmd); err != nil {
					return err
				}
			}
			var results []attachResult
			var failed error
			for _, path := range envelopes {
				rs, err := attachOne(cmd, d, path, to, replace, reg, &jf, tb)
				results = append(results, rs...)
				if err != nil && failed == nil {
					failed = fmt.Errorf("%s: %w", path, err)
				}
			}
			if err := printAttachResults(cmd, results, output); err != nil {
				return err
			}
			return failed
		},
	}
	cmd.Flags().StringArrayVar(&envelopes, "envelope", nil, "signed DSSE envelope to attach (repeatable)")
	cmd.Flags().BoolVar(&replace, "replace", false, "after the new one is listed, delete the image's older VSAs (by signed timeVerified)")
	cmd.Flags().StringVar(&to, "to", "auto", "where to attach: auto, referrers, cosign-att, jfrog-evidence or all")
	cmd.Flags().StringVar(&output, "format", formatText, "Output format: text (default) or json")
	cmd.Flags().StringVar(&trustBundle, "trust-bundle", "", "PEM CA certificates the verifier is given (the platform's signing.trust_bundle_pem); an intermediate it holds byte for byte is left out of the Sigstore bundle")
	jf.register(cmd, true)
	trust.register(cmd)
	cmd.AddCommand(jfrogKeyCmd())
	return cmd
}

// readTrustBundle reads --trust-bundle. Unset is nil: only a self-signed root
// is then left out. Set, it must parse, so a wrong path or an empty or garbage
// file fails before anything is written.
func readTrustBundle(path string) (*ocibundle.TrustBundle, error) {
	if path == "" {
		return nil, nil
	}
	p, err := os.ReadFile(path) //nolint:gosec // operator-named input file
	if err != nil {
		return nil, fmt.Errorf("--trust-bundle: %w", err)
	}
	tb, err := ocibundle.ParseTrustBundle(p)
	if err != nil {
		return nil, fmt.Errorf("--trust-bundle %s: %w", path, err)
	}
	return tb, nil
}

const (
	routeJFrog = "jfrog-evidence"
	routeAll   = "all"
)

// checkAttachFlags refuses a command line attach cannot act on.
func checkAttachFlags(envelopes []string, to, output string) error {
	switch {
	case len(envelopes) == 0:
		return errors.New("attach needs at least one --envelope")
	case !attachTargets[to]:
		return fmt.Errorf("--to %q: want auto, referrers, cosign-att, jfrog-evidence or all", to)
	case output != formatText && output != flagJSON:
		return fmt.Errorf("--format %q: want text or json", output)
	}
	return nil
}

var attachTargets = map[string]bool{"auto": true, routeAll: true, ociattach.RouteReferrers: true, ociattach.RouteCosignAtt: true, routeJFrog: true}

// attachResult is one route's outcome for one envelope, the --format json shape.
type attachResult struct {
	Envelope     string            `json:"envelope"`
	Route        string            `json:"route"`
	Reason       string            `json:"reason"`
	Ref          string            `json:"ref,omitempty"`
	Confirmed    bool              `json:"confirmed"`
	Error        string            `json:"error,omitempty"`
	KyvernoType  string            `json:"kyverno_type"`
	SingleWriter bool              `json:"single_writer"`
	JFrog        []jfrogevd.Result `json:"jfrog,omitempty"`
}

const jfrogNote = "note: jfrog-evidence is a JFrog-specific store; Kyverno does not read it."

const cosignAttNote = "note: cosign-att is a compatibility layout for Kyverno type: Cosign and cosign's .att tag. " +
	"It is a mutable tag, safe only with one writer per image at a time: serialize the job per image digest."

// attachOne attaches the envelope at path to d on every route to (or, for
// auto, detection) names, and reports each. A failure before any route is
// chosen is reported too, as one row naming --to, so --format json never
// leaves out an envelope that failed.
func attachOne(cmd *cobra.Command, d name.Digest, path, to string, replace bool, reg ociattach.Registry, jf *jfrogFlags, tb *ocibundle.TrustBundle) ([]attachResult, error) {
	unrouted := func(err error) ([]attachResult, error) {
		return []attachResult{{Envelope: path, Route: to, Reason: "failed before a route was chosen", Error: err.Error()}}, err
	}
	raw, err := os.ReadFile(path) //nolint:gosec // operator-named input file
	if err != nil {
		return unrouted(err)
	}
	var env dsse.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return unrouted(fmt.Errorf("not a DSSE envelope: %w", err))
	}
	routes, reasons, err := routesFor(d, env, to, reg)
	if err != nil {
		return unrouted(err)
	}
	var out []attachResult
	var failed error
	for _, route := range routes {
		res := attachResult{Envelope: path, Route: route, Reason: reasons[route], KyvernoType: ociattach.KyvernoTypeOf(route)}
		err := attachRoute(cmd, d, route, env, raw, replace, reg, jf, tb, &res)
		res.Confirmed = err == nil
		if err != nil {
			res.Error = err.Error()
			if failed == nil {
				failed = fmt.Errorf("%s: %w", route, err)
			}
		}
		out = append(out, res)
	}
	return out, failed
}

// routesFor is the routes to write and why: the one --to names, or for auto
// the detected route plus every route already holding this statement type.
func routesFor(d name.Digest, env dsse.Envelope, to string, reg ociattach.Registry) ([]string, map[string]string, error) {
	if to != "auto" && to != routeAll {
		return []string{to}, map[string]string{to: "forced by --to " + to}, nil
	}
	r, err := ociattach.RouteFor(d, env, reg)
	if err != nil {
		return nil, nil, err
	}
	reasons := map[string]string{r.Name: r.Reason}
	for _, a := range r.Also {
		reasons[a] = "already holds a statement of this type about the image"
	}
	routes := append([]string{r.Name}, r.Also...)
	if to == routeAll {
		routes = append(routes, routeJFrog)
		reasons[routeJFrog] = "--to all"
	}
	return routes, reasons, nil
}

// attachRoute writes env (raw, its file bytes) on one route and records the
// reference it wrote in res.
func attachRoute(cmd *cobra.Command, d name.Digest, route string, env dsse.Envelope, raw []byte, replace bool, reg ociattach.Registry, jf *jfrogFlags, tb *ocibundle.TrustBundle, res *attachResult) error {
	switch route {
	case ociattach.RouteReferrers:
		h, err := ociattach.AttachWith(d, env, replace, reg, ocibundle.Options{TrustBundle: tb})
		if err == nil {
			res.Ref = d.Context().Digest(h.String()).String()
		}
		return err
	case ociattach.RouteCosignAtt:
		res.SingleWriter = true
		if _, err := fmt.Fprintln(cmd.ErrOrStderr(), cosignAttNote); err != nil {
			return err
		}
		h, err := ociattach.AttachCosignAtt(d, raw, replace, reg)
		if err == nil {
			res.Ref = ociattach.AttTag(d).String() + "@" + h.String()
		}
		return err
	case routeJFrog:
		if _, err := fmt.Fprintln(cmd.ErrOrStderr(), jfrogNote); err != nil {
			return err
		}
		c, err := jf.client()
		if err != nil {
			return err
		}
		res.JFrog, err = jfrogevd.Attach(cmd.Context(), c, d, env, jfrogevd.Options{Alias: jf.alias, Replace: replace, Bundle: jf.bundle, TrustBundle: tb})
		if len(res.JFrog) > 0 {
			res.Ref = res.JFrog[0].Subject
		}
		return err
	}
	return fmt.Errorf("unknown route %q", route)
}

func printAttachResults(cmd *cobra.Command, results []attachResult, output string) error {
	if output == flagJSON {
		if results == nil {
			results = []attachResult{}
		}
		b, err := json.MarshalIndent(results, "", "  ")
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), string(actionsjson.Escape(b)))
		return err
	}
	for _, r := range results {
		var err error
		if r.Confirmed {
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "attached %s via %s (%s) as %s\n", r.Envelope, r.Route, r.Reason, r.Ref)
		} else {
			_, err = fmt.Fprintf(cmd.ErrOrStderr(), "not attached: %s via %s (%s): %s\n", r.Envelope, r.Route, r.Reason, r.Error)
		}
		if err != nil {
			return err
		}
	}
	return nil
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
timestamp, ready for cilock verify. The envelopes in the image's cosign
sha256-<hex>.att tag are read too. Without --outdir the envelopes go to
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
			reg := ociRegistry(cmd)
			envs, err := ociattach.Fetch(d, predicateType, reg)
			if err != nil {
				return err
			}
			att, err := ociattach.FetchCosignAtt(d, predicateType, reg)
			if err != nil {
				return err
			}
			envs = appendNew(envs, att)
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
			shown, err := listingForStdout(raw)
			if err != nil {
				return err
			}
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), string(shown)); err != nil {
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

// appendNew appends the envelopes of more that are not already in envs: the
// same envelope attached on two routes is downloaded once.
func appendNew(envs, more []dsse.Envelope) []dsse.Envelope {
	seen := map[string]bool{}
	for _, e := range envs {
		b, _ := json.Marshal(e)
		seen[string(b)] = true
	}
	for _, e := range more {
		b, _ := json.Marshal(e)
		if !seen[string(b)] {
			seen[string(b)] = true
			envs = append(envs, e)
		}
	}
	return envs
}
