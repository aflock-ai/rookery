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

package cli

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/archivista"
	"github.com/aflock-ai/rookery/attestation/bundle"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/fileinventory"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/attestation/phasetrace"
	attpolicy "github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/attestation/slsa"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/aflock-ai/rookery/attestation/workflow"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/aflock-ai/rookery/cilock/internal/policy"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/spf13/cobra"
)

// pemTypeCertificate is the PEM block Type for an X.509 certificate (RFC 7468
// §5). Both the verify path (which refuses any other block type) and the
// policy-from-bundles encoder must agree on it, or a policy would be built
// around blocks the verifier will not accept.
const pemTypeCertificate = "CERTIFICATE"

//nolint:funlen // Long and Example are help-text literals; RunE only routes to the verify modes (as RunCmd)
func VerifyCmd() *cobra.Command {
	vo := options.VerifyOptions{
		ArchivistaOptions:          options.ArchivistaOptions{},
		KMSVerifierProviderOptions: options.KMSVerifierProviderOptions{},
		VerifierOptions:            options.VerifierOptions{},
		SignerOptions:              options.SignerOptions{},
		KMSSignerProviderOptions:   options.KMSSignerProviderOptions{},
	}
	cmd := &cobra.Command{
		Use:   "verify [artifact-path]",
		Short: "Verifies evidence against a cilock policy",
		Long: "Verifies a policy provided key source and exits with code 0 if verification succeeds.\n\n" +
			"Point verify at the artifact itself — `cilock verify ./my-binary` — and its SHA-256 subject\n" +
			"is computed for you; no digest to extract or paste. The positional path is shorthand for\n" +
			"--artifactfile (a regular file) or --directory-path (a directory). With a platform session,\n" +
			"trust and the product's bound policy resolve automatically, so the flagless form needs no\n" +
			"other arguments. To verify by digest instead, pass --subjects sha256:<hex>.\n\n" +
			"With a session and no -p/--client, the platform verifies EVERY policy bound to the product\n" +
			"and the command passes only when each one passes with its own VSA. One line per binding is\n" +
			"printed; --format json carries a per-binding `bindings` array beside the overall verdict.",
		Example: `  # Verify a binary flagless: sha256 computed from the file, trust + bound
  # policy resolved from your platform session (cilock login)
  cilock verify ./my-binary

  # Verify a binary against a signed policy (positional artifact)
  cilock verify ./judge-api -p policy.json.signed --policy-ca-roots fulcio-root.pem

  # Verify a policy against local attestation files
  cilock verify -p policy.json -k policy-pub.pem -a build.att.json -a test.att.json

  # Verify a subject artifact, pulling evidence from Archivista
  cilock verify ./dist/app.tar.gz -p policy.json -k policy-pub.pem --enable-archivista

  # Verify a signed approval downloaded from Pushgate History (no policy)
  cilock verify --envelope ./approval.json

  # Fully offline verify from a bundle (no platform lookup)
  cilock verify -p policy.json -k policy-pub.pem --bundle evidence.tar.gz --offline

  # Gate on the EXIT CODE, never on grepped output:
  if cilock verify ./app -p policy.json.signed; then echo deploy; else echo blocked; fi
  # Machine-readable verdict for an agent (stdout = pure JSON, exit code = gate):
  cilock verify ./app -p policy.json.signed --format json
  # WARNING: piping to tail/grep replaces the exit code with the pipe's and
  # MASKS a verification failure — 'cilock verify ... | grep ...' is unsafe in a gate.`,
		Args:              cobra.MaximumNArgs(1),
		SilenceErrors:     true,
		SilenceUsage:      true,
		DisableAutoGenTag: true,
		PreRunE:           func(*cobra.Command, []string) error { return vo.ValidateOutputFormat() }, // #9311, before any I/O
		RunE: func(cmd *cobra.Command, args []string) error {
			// ENVELOPE MODE is decided first. The History chip's command
			// carries --platform-url and no -p, which is exactly the shape
			// platform mode would otherwise claim.
			if err := refuseOCIConflicts(cmd, vo); err != nil {
				return err
			}
			if cmd.Flags().Changed("envelope") {
				return verifyEnvelopeMode(cmd, vo, args)
			}

			if err := prepareVerifyOptions(cmd, &vo, args); err != nil {
				return err
			}

			// SLSA LEVEL MODE: the built-in L3 policy replaces -p, so it is
			// decided before platform mode (which would claim a flagless-policy
			// verify) and never falls through to the policy verifier.
			if cmd.Flags().Changed("slsa-level") {
				return runSLSALevelVerify(cmd, vo)
			}

			// PLATFORM MODE (verify-on-demand): a flagless-policy verify with
			// a platform session asks the platform's verify door — this
			// command IS the trigger, and the answer is a VSA. `-p` (a local
			// policy the platform cannot evaluate), `--client`, and
			// `--platform-url ""` all keep the local verifier below.
			//
			// Local-evidence/output flags do not decide the mode (that would
			// change existing invocations' meaning) — but the door cannot
			// honor them, so runPlatformVerify refuses the combination
			// rather than silently ignoring the flags (#8743).
			if platformVerifyMode(&vo) {
				return runPlatformVerify(cmd.Context(), vo, cmd.Flags().Changed)
			}

			verifiers, err := loadVerifiers(cmd.Context(), vo.VerifierOptions, vo.KMSVerifierProviderOptions, providersFromFlags("verifier", cmd.Flags()))
			if err != nil {
				return fmt.Errorf("failed to load verifier: %w", err)
			}

			// Signers are optional on `verify` — they are only used to sign the
			// VSA emitted via --vsa-outfile. If no --signer-* flags were set we
			// skip loading entirely and the VSA (if requested) will be written
			// as an unsigned in-toto Statement.
			var signers []cryptoutil.Signer
			signerProviders := providersFromFlags("signer", cmd.Flags())
			if len(signerProviders) > 0 {
				signers, err = loadSigners(cmd.Context(), vo.SignerOptions, vo.KMSSignerProviderOptions, signerProviders)
				if err != nil {
					return fmt.Errorf("failed to load signer: %w", err)
				}
			}

			return runVerify(cmd.Context(), vo, verifiers, signers, signerIdentityPinnedByFlags(cmd))
		},
	}
	vo.AddFlags(cmd)
	return cmd
}

// prepareVerifyOptions adopts the positional artifact and resolves the
// platform-derived defaults, before any verify mode is chosen.
func prepareVerifyOptions(cmd *cobra.Command, vo *options.VerifyOptions, args []string) error {
	// Positional artifact path is shorthand for --artifactfile (file)
	// or --directory-path (directory). Explicit flags win; a positional
	// arg alongside a conflicting flag is a usage error.
	if len(args) == 1 {
		if err := adoptPositionalArtifact(vo, args[0]); err != nil {
			return err
		}
	}
	// Resolve platform-derived defaults the same way `cilock run`
	// does so verify-side endpoint defaults match the run-side
	// of the workflow. `--platform-url ""` opts out for fully
	// offline verify.
	return vo.ResolvePlatformDefaults(cmd)
}

func runVerify(ctx context.Context, vo options.VerifyOptions, verifiers []cryptoutil.Verifier, signers []cryptoutil.Signer, signerPinnedByFlags bool) error { //nolint:gocognit,gocyclo,funlen
	endSetup := phasetrace.Span("verify setup (trust, boundary evidence, policy load)", "")
	var (
		collectionSource source.Sourcer
		archivistaClient *archivista.Client
		archivistaRec    *source.RecordingSource
	)
	// A container's memory limit is invisible to Go; without GOMEMLIMIT the
	// kernel OOM-kills a large verify before the Rego memory guard refuses it
	// (#19084).
	attpolicy.ApplyContainerMemoryLimit()
	classScope, changeList, err := classScopeFromFlags(ctx, vo)
	if err != nil {
		return err
	}
	algorithmCutoff, err := algorithmCutoffFromFlags(vo.AlgorithmRetireAfter, vo.CountersignKeySHA256)
	if err != nil {
		return err
	}
	memSource := source.NewMemorySource()
	collectionSource = memSource

	if vo.ArchivistaOptions.Enable {
		var err error
		archivistaClient, err = vo.ArchivistaOptions.Client()
		if err != nil {
			return fmt.Errorf("failed to create archivista client: %w", err)
		}
		archivistaSrc := source.NewArchivistaSource(archivistaClient)
		if vo.OutputBundlePath != "" {
			archivistaRec = source.NewRecordingSource(archivistaSrc)
			collectionSource = source.NewMultiSource(collectionSource, archivistaRec)
		} else {
			collectionSource = source.NewMultiSource(collectionSource, archivistaSrc)
		}
	}

	// Embedded policy trust: roots + signer identity compiled into this cilock
	// build for verifying the POLICY signature only. Attestation trust always
	// comes from the policy itself, never from here.
	//
	// --no-embedded-trust (or CILOCK_NO_EMBEDDED_TRUST) opts out: the binary stops
	// auto-trusting its baked platform roots/signer and behaves like a stock build,
	// so verify requires explicit --policy-ca-roots / --policy-timestamp-servers /
	// --policy-* identity. Inspect what is baked in with `cilock version`.
	emb, err := loadEmbeddedPolicyTrust(vo)
	if err != nil {
		return err
	}
	var embFulcioRoots []*x509.Certificate
	if emb != nil {
		embFulcioRoots = emb.fulcioRoots
	}

	if vo.KeyPath == "" && len(vo.PolicyCARootPaths) == 0 && len(vo.PolicyCARootsPEM) == 0 && len(verifiers) == 0 && len(embFulcioRoots) == 0 {
		return fmt.Errorf("must supply a public key, CA certificates, a verifier, or a cilock built with embedded policy trust")
	}

	if !vo.ArchivistaOptions.Enable && len(vo.AttestationFilePaths) == 0 && len(vo.BundlePaths) == 0 && vo.OCIRef == "" {
		// Name the subject we already computed for the operator's artifact, so
		// the flagless journey's dead-end tells the WHOLE story: the digest is
		// ready — only the evidence source is missing.
		if vo.ArtifactFilePath != "" {
			if ds, derr := cryptoutil.CalculateDigestSetFromFile(vo.ArtifactFilePath, []cryptoutil.DigestValue{{Hash: crypto.SHA256, GitOID: false}}); derr == nil {
				return fmt.Errorf("subject sha256:%s computed from %s, but there is no attestation source to verify it against: pass -a/--attestations or --bundle, or enable archivista (log in with `cilock login`, or --enable-archivista)", suppliedSHA256(ds), vo.ArtifactFilePath)
			}
		}
		return fmt.Errorf("must specify attestation file paths, attestation bundles, or enable archivista as an attestation source")
	}

	if vo.KeyPath != "" {
		keyFile, err := os.Open(vo.KeyPath)
		if err != nil {
			return fmt.Errorf("failed to open key file: %w", err)
		}

		defer func() {
			if err := keyFile.Close(); err != nil {
				log.Errorf("failed to close key file: %v", err)
			}
		}()

		v, err := cryptoutil.NewVerifierFromReader(keyFile)
		if err != nil {
			return fmt.Errorf("failed to create verifier: %w", err)
		}

		verifiers = append(verifiers, v)
	}

	trust, err := resolvePolicySignatureTrust(&vo, emb, !signerPinnedByFlags)
	if err != nil {
		return err
	}
	logPolicyTrust(trust.roots, trust.tsaCerts, vo)
	// ALPS 2 boundary evidence, read once and refused up front when the flags
	// are half given or a file will not decode.
	anchor := platformAnchorRoots(vo.PlatformAnchorPEM)
	anchorReport := platformAnchorReport(anchor, vo.PlatformAnchorSource)
	logPlatformAnchor(anchorReport)
	signerReport := platformSignerReport(anchorReport, vo.PlatformSigner, vo.PlatformSignerSource)
	logPlatformSigner(signerReport)
	boundary, err := loadBoundaryEvidence(ctx, vo, anchor, trust.timestampVerifiers)
	if err != nil {
		return err
	}

	// No -p/--policy given: resolve the policy the PLATFORM binds to this
	// session's product (session -> bound product -> bound policy -> Archivista
	// gitoid) and verify against that, printing loud provenance for the policy
	// we are about to trust. An explicit -p always wins and never reaches this
	// path; without a session or binding this fails closed with the fix named.
	if vo.PolicyFilePath == "" {
		gitoid, err := resolveBoundPolicyRef(ctx, &vo)
		if err != nil {
			return err
		}
		vo.PolicyFilePath = gitoid
	}

	policyEnvelope, policyStored, err := policy.LoadPolicyStored(ctx, vo.PolicyFilePath, archivistaClient)
	if err != nil {
		return fmt.Errorf("failed to open policy file: %w", err)
	}
	endSetup("")

	endSubjects := phasetrace.Span("verify subject digests", "")
	subjects := []cryptoutil.DigestSet{}
	const fileURIScheme = "file"
	vsaSubjects := make(map[string]cryptoutil.DigestSet)
	var resourceURI string
	addVSASubject := func(name string, digest cryptoutil.DigestSet, uri string) {
		vsaSubjects[name] = digest
		if resourceURI == "" {
			resourceURI = uri
		}
	}
	// suppliedDigests records the algorithm:hex digests the operator asked cilock to
	// bind (from --directory-path / --artifactfile / --subjects), in supply
	// order. On a passing verify these drive the "verified: <digest> bound to
	// step ... subject ..." binding line so a green run confirms the binding
	// was to THEIR file, not just that the policy was satisfiable.
	var suppliedDigests []string
	var artifactDirDigest string
	if len(vo.ArtifactDirectoryPath) > 0 {
		artifactDigestSet, err := cryptoutil.CalculateDigestSetFromDir(vo.ArtifactDirectoryPath, []cryptoutil.DigestValue{{Hash: crypto.SHA256, GitOID: false}})
		if err != nil {
			return fmt.Errorf("failed to calculate dir digest: %w", err)
		}

		log.Infof("subject: sha256:%s (computed from directory %s)", suppliedSHA256(artifactDigestSet), vo.ArtifactDirectoryPath)
		subjects = append(subjects, artifactDigestSet)
		absPath, err := filepath.Abs(vo.ArtifactDirectoryPath)
		if err != nil {
			return err
		}
		addVSASubject(vo.ArtifactDirectoryPath, artifactDigestSet, (&url.URL{Scheme: fileURIScheme, Path: filepath.ToSlash(absPath)}).String())
		// A directory's digest is a dirhash ("dirHash" in the subject map),
		// never a plain sha256, so it is bound under its own algorithm name.
		if names, nerr := artifactDigestSet.ToNameMap(); nerr == nil && names["dirHash"] != "" {
			artifactDirDigest = "dirHash:" + names["dirHash"]
			suppliedDigests = append(suppliedDigests, artifactDirDigest)
		}
	}

	var artifactFileDigestHex string
	if len(vo.ArtifactFilePath) > 0 {
		artifactDigestSet, err := cryptoutil.CalculateDigestSetFromFile(vo.ArtifactFilePath, []cryptoutil.DigestValue{{Hash: crypto.SHA256, GitOID: false}})
		if err != nil {
			return fmt.Errorf("failed to calculate artifact digest: %w", err)
		}

		artifactFileDigestHex = artifactDigestSet[cryptoutil.DigestValue{Hash: crypto.SHA256, GitOID: false}]
		// Loud provenance for the auto-computed subject: the operator pointed
		// at a file, so say exactly which digest that became BEFORE any
		// verification output — same doctrine as the bound-policy line.
		log.Infof("subject: sha256:%s (computed from %s)", artifactFileDigestHex, vo.ArtifactFilePath)
		subjects = append(subjects, artifactDigestSet)
		absPath, err := filepath.Abs(vo.ArtifactFilePath)
		if err != nil {
			return err
		}
		addVSASubject(vo.ArtifactFilePath, artifactDigestSet, (&url.URL{Scheme: fileURIScheme, Path: filepath.ToSlash(absPath)}).String())
		suppliedDigests = append(suppliedDigests, "sha256:"+artifactFileDigestHex)
	}

	for _, subDigest := range vo.AdditionalSubjects {
		digestSet, _, err := parseSubjectDigest(subDigest)
		if err != nil {
			return err
		}
		subjects = append(subjects, digestSet)
		addVSASubject(subDigest, digestSet, "urn:"+subDigest)
		for algorithm, spec := range subjectDigestAlgorithms {
			if h := digestSet[spec.value]; h != "" {
				suppliedDigests = append(suppliedDigests, algorithm+":"+h)
			}
		}
	}

	var ociDigest name.Digest
	var ociBinding string
	if vo.OCIRef != "" {
		d, ds, err := ociSubject(vo.OCIRef)
		if err != nil {
			return err
		}
		ociDigest = d
		ociBinding = "sha256:" + suppliedSHA256(ds)
		log.Infof("subject: %s (the image %s)", ociBinding, d)
		subjects = append(subjects, ds)
		addVSASubject(d.String(), ds, "oci://"+d.String())
		suppliedDigests = append(suppliedDigests, ociBinding)
	}

	if len(subjects) == 0 {
		return buildNoSubjectError(vo)
	}
	endSubjects("")

	// Track every envelope we explicitly load so --output-bundle can emit a
	// portable replay artifact at the end. Archivista-fetched envelopes are
	// captured separately via the RecordingSource wrapper above.
	endLoad := phasetrace.Span("verify load evidence envelopes", "")
	var loadedEnvelopes []dsse.Envelope
	explicitPaths := make(map[string]bool, len(vo.AttestationFilePaths))
	for _, path := range vo.AttestationFilePaths {
		explicitPaths[path] = true
	}

	collectionGitoids := make(map[string]string, len(vo.AttestationFilePaths))
	for _, path := range vo.AttestationFilePaths {
		env, gid, err := loadEnvelopeWithGitoid(path)
		collectionGitoids[path] = gid
		if err != nil {
			return fmt.Errorf("failed to load attestation file: %w", err)
		}
		if err := memSource.LoadEnvelope(path, env); err != nil {
			return fmt.Errorf("failed to load attestation file: %w", err)
		}
		loadedEnvelopes = append(loadedEnvelopes, env)
		// Local inventory retention is independent of upload consent. Filename
		// adjacency discovers candidates; only the signed digest authorizes them.
		sidecars, _ := discoverSidecarsExcept(path, explicitPaths)
		for _, sidecar := range sidecars {
			if (sidecar.predicateType != fileinventory.Type && !attestation.IsTraceCompanionType(sidecar.predicateType)) || explicitPaths[sidecar.path] {
				continue
			}
			raw, err := readCompanionFile(sidecar.path)
			if err != nil {
				continue
			}
			var companion dsse.Envelope
			if err := json.Unmarshal(raw, &companion); err != nil {
				continue
			}
			if err := memSource.LoadEnvelope(sidecar.path, companion); err != nil {
				continue
			}
			loadedEnvelopes = append(loadedEnvelopes, companion)
		}
	}

	for _, path := range vo.BundlePaths {
		envs, err := loadEnvelopesFromBundle(path, memSource)
		if err != nil {
			return fmt.Errorf("failed to load bundle %q: %w", path, err)
		}
		loadedEnvelopes = append(loadedEnvelopes, envs...)
	}
	if vo.OCIRef != "" {
		envs, err := loadOCIEvidence(ctx, ociDigest, memSource)
		if err != nil {
			return err
		}
		loadedEnvelopes = append(loadedEnvelopes, envs...)
	}
	endLoad("")

	// Detached material manifests carried by the envelopes we just loaded. The
	// engine matches each to its collection by the digest that collection's
	// SIGNED predicate names, so an unrelated manifest in the same bundle can
	// never stand in for the right one. Empty for every inline collection,
	// which is today's default.
	endExpand := phasetrace.Span("verify index manifests and expand subjects", "")
	materialManifests := indexMaterialManifests(loadedEnvelopes)
	remoteInventories := source.InventoryLookup(ctx, collectionSource)
	inventoryLookup := func(digest string) ([]byte, bool) {
		if body, found := materialManifests.lookup(digest); found {
			return body, true
		}
		body, found := remoteInventories(digest)
		if found {
			materialManifests[digest] = body
		}
		return body, found
	}

	// Resolve compact companions before matching a file to its tree subject.
	// Discovery, chain hydration and final binding share one bounded cache and
	// the configured source, which is memory-only when Archivista is disabled.
	// The bridge validates the parent commitment; the engine verifies its signer.
	subjects = expandSubjectsWithInventoryLookup(subjects, loadedEnvelopes, vo.ArtifactFilePath, artifactFileDigestHex, inventoryLookup)
	endExpand("")

	verifyOpts := []workflow.VerifyOption{
		workflow.VerifyWithSubjectDigests(subjects),
		workflow.VerifyWithMaterialManifests(materialManifests),
		workflow.VerifyWithInventoryLookup(inventoryLookup),
		workflow.VerifyWithTraceLookup(source.TraceLookupTypes(ctx, collectionSource, attestation.TraceCompanionTypes, commandrun.MaxTraceCompanionBytes)),
		workflow.VerifyWithCollectionSource(collectionSource),
		workflow.VerifyWithPolicyTimestampAuthorities(trust.timestampVerifiers),
		workflow.VerifyWithPolicyCARoots(trust.roots),
		workflow.VerifyWithPolicyCAIntermediates(trust.intermediates),
		workflow.VerifyWithPolicyCertConstraints(vo.PolicyCommonName, vo.PolicyDNSNames, vo.PolicyEmails, vo.PolicyOrganizations, vo.PolicyURIs),
		workflow.VerifyWithPolicyFulcioCertExtensions(vo.PolicyFulcioCertExtensions),
	}
	if vo.PolicyMinAssurance != "" {
		verifyOpts = append(verifyOpts, workflow.VerifyWithPolicyMinAssurance(vo.PolicyMinAssurance))
	}
	if classScope != nil {
		verifyOpts = append(verifyOpts, workflow.VerifyWithClassScope(*classScope))
	}
	if algorithmCutoff != nil {
		// The engine decides every step's signers under it, before any
		// threshold, gate or cross-step read counts them (#25757).
		algorithmCutoff.Records = countersignRecordsFrom(archivistaClient)
		// The policy's own signer is decided over the bytes it was read
		// from (#25825).
		algorithmCutoff.PolicyStored = &policyStored
		verifyOpts = append(verifyOpts, workflow.VerifyWithAlgorithmCutoff(*algorithmCutoff))
	}
	if len(signers) > 0 {
		verifyOpts = append(verifyOpts, workflow.VerifyWithSigners(signers...))
	}

	endWorkflow := phasetrace.Span("verify workflow.Verify (policy signature, search, every step)", "")
	verifiedEvidence, verifyErr := workflow.Verify(ctx, policyEnvelope, verifiers, verifyOpts...)
	endWorkflow("")
	logClassScope(classScope, changeList, verifiedEvidence.StepResults)
	if archivistaRec != nil {
		for digest, body := range indexMaterialManifests(archivistaRec.Envelopes()) {
			materialManifests[digest] = body
		}
	}
	endBinding := phasetrace.Span("verify artifact binding", "")
	var artifactBindingErr error
	if verifyErr == nil {
		// Every artifact the operator pointed at (file or directory) must be
		// bound by a passed step. --subjects digests are search seeds and keep
		// their informational "did NOT match" note, unless a VSA is signed.
		for _, qualified := range namedArtifacts(artifactFileDigestHex, artifactDirDigest, ociBinding) {
			if err := requireArtifactBinding(qualified, verifiedEvidence.StepResults, verifiedEvidence.ExternalResults, materialManifests, inventoryLookup); err != nil {
				artifactBindingErr = err
				break
			}
		}
		verifyErr = artifactBindingErr
	}
	// Every subject the VSA would name must be one the evidence covers,
	// --subjects digests included (Adobe POC finding F17).
	if verifyErr == nil && vo.VSAOutFilePath != "" {
		artifactBindingErr = requireVSASubjectBindings(vsaSubjects, verifiedEvidence.StepResults, verifiedEvidence.ExternalResults, materialManifests, inventoryLookup)
		verifyErr = artifactBindingErr
	}
	endBinding("")
	defer phasetrace.Span("verify output bundle, VSA, report", "")("")

	// Write the bundle BEFORE the VSA so a single verify can emit both even on
	// failure. Like the VSA, a bundle is useful on a FAILED verify — it lets
	// an operator replay the exact evidence set offline to triage why the
	// policy rejected it.
	if writeErr := maybeWriteOutputBundle(vo, subjects, loadedEnvelopes, archivistaRec); writeErr != nil {
		if verifyErr != nil {
			return fmt.Errorf("failed to verify policy: %w (additionally, failed to write output bundle: %v)", verifyErr, writeErr)
		}
		return fmt.Errorf("failed to write output bundle: %w", writeErr)
	}

	// Write the VSA to disk BEFORE returning — on both pass and fail. A failed
	// VSA is still valuable diagnostic evidence and can legitimately be the
	// input to a downstream policy that must know the previous stage failed.
	// A structural artifact-binding failure has no VSA verdict. The workflow's
	// earlier PASSED summary must not escape as a successful artifact decision.
	// Nor does a verify that never reached a verdict (unreadable evidence, a
	// refused evaluator, a policy whose signature fails): its summary is empty,
	// and signing it would publish a VSA that decides nothing (#8121).
	verdictReached := verifiedEvidence.VerificationSummary.VerificationResult == slsa.PassedVerificationResult ||
		verifiedEvidence.VerificationSummary.VerificationResult == slsa.FailedVerificationResult
	if vo.VSAOutFilePath != "" && artifactBindingErr == nil && !verdictReached {
		log.Warnf("no VSA written to %s: verification reached no verdict", vo.VSAOutFilePath)
	}
	if vo.VSAOutFilePath != "" && artifactBindingErr == nil && verdictReached {
		verifiedEvidence.VerificationSummary.ResourceURI = resourceURI
		if writeErr := writeVSAOutfile(vo.VSAOutFilePath, vsaSubjects, verifiedEvidence, signers, newTimestampers(vo.VSATimestampServers, vo.VSATimestampAllowHTTP)); writeErr != nil {
			// Prefer reporting the verification failure (the more important
			// signal) but always surface the write failure as well so it is
			// never silently swallowed.
			if verifyErr != nil {
				return fmt.Errorf("failed to verify policy: %w (additionally, failed to write VSA outfile: %v)", verifyErr, writeErr)
			}
			return fmt.Errorf("failed to write VSA outfile: %w", writeErr)
		}
	}

	if verifyErr != nil { //nolint:nestif
		// Hunt the step rejection reasons for a precise trust-mismatch
		// diagnostic (same Common Name, different key — the "wrong platform"
		// case). When present it is the actionable root cause, so we surface it
		// PROMINENTLY above the generic per-step reasons and carry it into the
		// returned error so a programmatic caller can pull it out via errors.As.
		trustMismatch := findTrustMismatch(verifyErr, verifiedEvidence.StepResults)
		if trustMismatch != nil {
			log.Error(trustMismatch.Error())
		}
		if verifiedEvidence.StepResults != nil {
			log.Error("Verification failed")
			log.Error("Evidence:")
			for _, step := range slices.Sorted(maps.Keys(verifiedEvidence.StepResults)) {
				result := verifiedEvidence.StepResults[step]
				log.Errorf("Step: %q", step)
				if len(result.Passed) > 0 {
					log.Infof("Passed with evidence: %q", result.Passed[0].Collection.Reference)
					continue
				}
				for _, p := range result.Rejected {
					if p.Collection.Collection.Name != "" {
						log.Errorf("collection rejected: %q, Reason: %q ", p.Collection.Collection.Name, p.Reason)
					} else {
						log.Errorf("verification failure: Reason: %q", p.Reason)
					}
				}
			}
		}
		// Under --format json, still emit a machine-readable {passed:false}
		// verdict on stdout so a gate consuming the JSON sees the failure (the
		// exit code remains the canonical signal). Emitted before the error
		// return so it always lands.
		// A verification that could not read its evidence judged nothing: it is
		// an error (exit 2), not a denial (exit 1).
		verdict, code := classifyVerifyFailure(verifyErr)
		if verdict == VerdictError {
			if vo.PlatformDisabled && vo.ArchivistaOptions.Enable && strings.Contains(verifyErr.Error(), "401") {
				log.Error("Archivista refused the request (401): --offline (or an empty --platform-url) turns off the platform session, so nothing authenticates the evidence lookup. Drop it to use your `cilock login` session, or point --archivista-server at a store that needs no credentials.")
			}
		}
		causes := verifyErr
		hint := exportedTypeHint(verifyErr, verifiedEvidence.StepResults)
		if hint != "" {
			verifyErr = fmt.Errorf("%w\n%s", verifyErr, hint)
		}
		wrapped := fmt.Errorf("failed to verify policy: %w", verifyErr)
		if trustMismatch != nil {
			// errors.Join keeps the trust-mismatch error reachable via
			// errors.As at the top level while preserving the original
			// verifyErr chain for existing callers.
			wrapped = fmt.Errorf("failed to verify policy: %w", errors.Join(trustMismatch, verifyErr))
		}
		rejection := &verifyRejectionError{err: wrapped, steps: verifiedEvidence.StepResults}
		exitErr := &VerifyExitError{Code: code, Err: rejection}
		if verdict != VerdictError && !vo.OutputJSON() {
			r := &denialReport{steps: denialSteps(verifiedEvidence.StepResults), externals: denialExternals(causes), hint: hint}
			if len(r.steps) > 0 || len(r.externals) > 0 {
				rejection.report = r
			}
		}
		if vo.OutputJSON() {
			jv := VerifyVerdict{Passed: false, Verdict: verdict, PlatformAnchor: anchorReport, PlatformSigner: signerReport}
			if verdict == VerdictError {
				jv.Error = causes.Error()
			} else {
				jv.Error = exitErr.Error()
				jv.Summary, _, _ = strings.Cut(jv.Error, "\n")
				jv.Steps = denialSteps(verifiedEvidence.StepResults)
				jv.Externals = denialExternals(causes)
			}
			if werr := writeVerifyVerdictJSON(os.Stdout, jv); werr != nil {
				log.Errorf("failed to emit JSON verify verdict: %v", werr)
			}
		}
		return exitErr
	}

	log.Info("Verification succeeded")
	log.Info("Evidence:")
	num := 0
	for step, result := range verifiedEvidence.StepResults {
		log.Infof("Step: %q", step)
		for _, p := range result.Passed {
			log.Infof("%d: %q", num, p.Collection.Reference)
			num++
		}
	}
	// Confirm WHICH supplied artifact bound, and to which step's subject — a
	// green verify otherwise leaves the binding implicit. Written to stderr
	// alongside the evidence log.
	// Detached material manifests carried by the envelopes this verify already
	// loaded. Used only to restore leaf-level binding DETAIL; the pass/fail
	// decision was made above and does not depend on it.
	verdictManifests := materialManifests
	writeVerifyBindingLines(os.Stderr, suppliedDigests, verifiedEvidence.StepResults, verifiedEvidence.ExternalResults, verdictManifests)
	// Steps that passed only on raw keys or long-lived certificates: reported,
	// not refused (#24734, docs/design/planned/restricted-runner-signing.md).
	weakSigners := weakSignerReport(verifiedEvidence.StepResults)
	writeWeakSignerWarnings(os.Stderr, weakSigners)
	// The ceiling of the evidence just accepted, and what would raise it. Read
	// from the verified leaves and attestations only, never this machine.
	bc := &boundaryContext{ev: boundary, gitoids: collectionGitoids, now: time.Now().UTC()}
	if boundary == nil {
		bc.platform = platformBoundaryFor(ctx, vo, archivistaClient, anchor, trust.timestampVerifiers)
	}
	guidance := verifyGuidanceWith(verifiedEvidence.StepResults, anchor, bc)
	// One line, as run prints it; the JSON verdict carries the whole block.
	options.WriteStandards(os.Stderr, guidance, false, "", "--format json")
	if vo.OutputJSON() {
		verdict := buildVerifyVerdict(suppliedDigests, verifiedEvidence.StepResults, verifiedEvidence.ExternalResults, verdictManifests)
		verdict.Standards = guidance
		verdict.PlatformAnchor = anchorReport
		verdict.PlatformSigner = signerReport
		verdict.ChangeList = changeList
		verdict.PassedExternals = passedExternalsReport(verifiedEvidence.ExternalResults)
		verdict.WeakSigners = weakSigners
		if werr := writeVerifyVerdictJSON(os.Stdout, verdict); werr != nil {
			log.Errorf("failed to emit JSON verify verdict: %v", werr)
		}
	}
	return nil
}

// logPolicyTrust prints the trust anchors that will gate policy-signature
// verification — the CA root(s), timestamp root(s), and signer identity
// constraint — so an operator can see exactly what this run trusts, whether it
// came from --policy-* flags or from trust compiled into the binary. Trust
// should never be invisible.
func logPolicyTrust(policyRoots, tsaRootCerts []*x509.Certificate, vo options.VerifyOptions) {
	if len(policyRoots) == 0 && len(tsaRootCerts) == 0 && len(vo.PolicyURIs) == 0 {
		return // key-based verify with no x509 policy trust; nothing to show
	}
	log.Infof("policy trust anchors (%d CA root(s), %d timestamp root(s)):", len(policyRoots), len(tsaRootCerts))
	for _, c := range policyRoots {
		log.Infof("  policy CA root: %s [sha256:%s]", certSubject(c), certFingerprint(c))
	}
	for _, c := range tsaRootCerts {
		log.Infof("  policy timestamp root: %s [sha256:%s]", certSubject(c), certFingerprint(c))
	}
	ext := vo.PolicyFulcioCertExtensions
	log.Infof("  policy signer: uris=%v issuer=%q sourceRepositoryURI=%q buildConfigURI=%q",
		vo.PolicyURIs, ext.Issuer, ext.SourceRepositoryURI, ext.BuildConfigURI)
}

// signerIdentityFlags are the policy signer-identity flags. If the operator set
// ANY of them, embedded trust must NOT supply the signer identity (flags win).
var signerIdentityFlags = []string{
	"policy-commonname",
	"policy-dns-names",
	"policy-emails",
	"policy-organizations",
	"policy-uris",
	"policy-fulcio-oidc-issuer",
	"policy-fulcio-source-repository-uri",
	"policy-fulcio-build-config-uri",
	"policy-fulcio-runner-environment",
	"policy-fulcio-build-trigger",
	"policy-fulcio-source-repository-digest",
	"policy-fulcio-source-repository-identifier",
	"policy-fulcio-source-repository-ref",
	"policy-fulcio-run-invocation-uri",
	// An assurance minimum names the kind of signer (a person at AAL2), which
	// the embedded release-workflow identity never is. Setting it alone keeps
	// embedded identity out, and with no identity pinned the signer is refused
	// (policysig TestPolicyMinAssuranceIsNotAnIdentity), fail-closed.
	"policy-min-assurance",
}

// signerIdentityPinnedByFlags reports whether the operator explicitly set any
// policy signer-identity flag. Detection is by cobra's Changed (not by value)
// so a flag with a non-empty default — notably --policy-fulcio-oidc-issuer —
// is correctly recognized when set explicitly. When true, embedded trust must
// not overwrite the operator's signer constraint (flags override embedded).
func signerIdentityPinnedByFlags(cmd *cobra.Command) bool {
	for _, name := range signerIdentityFlags {
		if f := cmd.Flags().Lookup(name); f != nil && f.Changed {
			return true
		}
	}
	return false
}

func certSubject(c *x509.Certificate) string {
	if s := c.Subject.String(); s != "" {
		return s
	}
	return "(no subject)"
}

func certFingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

// writeVSAOutfile writes the Verification Summary Attestation to disk.
//
// When signers are supplied, it signs the VSA as a DSSE envelope (same format
// stored in Archivista). Without signers, it emits an unsigned in-toto
// Statement JSON — still consumable by downstream policies that don't require
// a functionary-signed VSA, but logged with a warning so users know chaining
// policies that require signatures will reject it.
//
// A failed VSA is legitimately useful — policies may want to inspect that a
// previous verification FAILED — so this function writes regardless of
// verification outcome.
//
// The statement's subjects are the artifacts verified (#9836): a VSA consumer
// matches it to an artifact by digest. The input attestations stay in the
// predicate's inputAttestations.
func writeVSAOutfile(path string, subjects map[string]cryptoutil.DigestSet, evidence workflow.VerifyResult, signers []cryptoutil.Signer, timestampers []timestamp.Timestamper) error {
	if len(subjects) == 0 {
		return fmt.Errorf("the VSA names no artifact: verify an artifact or pass --subjects to write --vsa-outfile")
	}
	evidence.VerificationSummary.Verifier.ID = slsa.PolicyVerifierID
	// Generic policy verification does not evaluate a SLSA build level.
	evidence.VerificationSummary.VerifiedLevels = slsa.VerifiedLevelsFor(evidence.VerificationSummary.VerificationResult)

	predicateBytes, err := marshalVSAPredicate(evidence)
	if err != nil {
		return fmt.Errorf("failed to marshal VSA predicate: %w", err)
	}
	return writeVSAStatement(path, predicateBytes, subjects, signers, timestampers)
}

// writeVSAStatement wraps a VSA predicate in an in-toto statement over
// subjects and writes it to path: a signed DSSE envelope with signers, or the
// unsigned statement (with a warning) without.
func writeVSAStatement(path string, predicateBytes []byte, subjects map[string]cryptoutil.DigestSet, signers []cryptoutil.Signer, timestampers []timestamp.Timestamper) error {
	if len(signers) == 0 {
		log.Warn("VSA written without a signer — downstream policies that require a functionary-signed VSA will reject this file. Pass --signer-* flags to produce a signed DSSE envelope.")
		stmt, sErr := intoto.NewStatementV1(slsa.VerificationSummaryPredicate, predicateBytes, subjects)
		if sErr != nil {
			return fmt.Errorf("failed to build unsigned VSA statement: %w", sErr)
		}
		stmtBytes, sErr := json.Marshal(stmt)
		if sErr != nil {
			return fmt.Errorf("failed to marshal unsigned VSA statement: %w", sErr)
		}
		if wErr := os.WriteFile(path, stmtBytes, 0o600); wErr != nil { //nolint:gosec // G304/G703: path is from --vsa-outfile CLI flag
			return fmt.Errorf("failed to write VSA outfile: %w", wErr)
		}
		return nil
	}

	stmt, err := intoto.NewStatementV1(slsa.VerificationSummaryPredicate, predicateBytes, subjects)
	if err != nil {
		return fmt.Errorf("failed to build VSA statement: %w", err)
	}
	stmtBytes, err := json.Marshal(stmt)
	if err != nil {
		return fmt.Errorf("failed to marshal VSA statement: %w", err)
	}
	envelope, err := dsse.Sign(intoto.PayloadType, bytes.NewReader(stmtBytes),
		dsse.SignWithSigners(signers...),
		dsse.SignWithTimestampers(timestampers...),
	)
	if err != nil {
		return fmt.Errorf("failed to sign VSA envelope: %w", err)
	}
	envBytes, err := json.Marshal(envelope)
	if err != nil {
		return fmt.Errorf("failed to marshal VSA envelope: %w", err)
	}
	if err := os.WriteFile(path, envBytes, 0o600); err != nil { //nolint:gosec // G304/G703: path is from --vsa-outfile CLI flag
		return fmt.Errorf("failed to write VSA outfile: %w", err)
	}
	return nil
}

// maybeWriteOutputBundle materialises --output-bundle when set, combining
// explicitly loaded envelopes with anything the Archivista RecordingSource
// captured during verify. Returns nil when --output-bundle is empty.
func maybeWriteOutputBundle(vo options.VerifyOptions, subjects []cryptoutil.DigestSet, loaded []dsse.Envelope, rec *source.RecordingSource) error {
	if vo.OutputBundlePath == "" {
		return nil
	}
	bundleSubjects := make([]string, 0, len(subjects))
	for _, ds := range subjects {
		for _, digest := range ds {
			bundleSubjects = append(bundleSubjects, digest)
		}
	}
	var archivistaEnvs []dsse.Envelope
	if rec != nil {
		archivistaEnvs = rec.Envelopes()
	}
	bundleSource := bundle.SourceFile
	if vo.ArchivistaOptions.Enable {
		bundleSource = bundle.SourceVerifyExport
	}
	return writeOutputBundle(vo.OutputBundlePath, bundleSubjects, bundleSource, vo.ArchivistaOptions.Url, loaded, archivistaEnvs)
}

// buildNoSubjectError returns the operator-facing error when verify is
// invoked without --artifactfile / --directory-path / --subjects. It
// best-effort scans any supplied --attestations / --bundle files for
// in-toto subjects and pastes the first few sha256 digests into the
// error message so the operator can copy them straight into --subjects
// without cracking the DSSE payload with jq.
//
// Black-box UX test follow-up: cobra's MarkFlagsOneRequired was firing
// before this code could run, so the helpful candidate-listing was
// invisible. The flag-group constraint has been removed in favour of
// this custom error.
func buildNoSubjectError(vo options.VerifyOptions) error {
	const baseMsg = "at least one subject is required (cilock verifies an attestation AGAINST an artifact — " +
		"the subject is the entry point into the attestation graph).\n" +
		"  Provide one of:\n" +
		"    --artifactfile <path>     hash the file you're verifying\n" +
		"    --directory-path <dir>    hash the directory you're verifying\n" +
		"    --subjects <sha256:hex>   pass a digest directly (repeatable)"

	msg := baseMsg
	// --commit anchors only a platform verify; this local one never reads it,
	// so say how to name the commit here rather than leave the flag looking
	// ignored (#13459).
	if c := strings.TrimSpace(vo.CommitHash); c != "" {
		msg += "\n  --commit anchors a platform verify only; this local verify does not read it.\n" +
			"  Name the commit as a subject instead: --subjects sha1:" + c
	}
	candidates := candidateSubjectsFromEnvelopes(append([]string(nil), append(vo.AttestationFilePaths, vo.BundlePaths...)...))
	if len(candidates) == 0 {
		return fmt.Errorf("%s", msg)
	}
	return fmt.Errorf("%s\n  Candidates found in the supplied envelope(s):\n    --subjects %s",
		msg, strings.Join(candidates, "\n    --subjects "))
}

// candidateSubjectsFromEnvelopes scans the supplied attestation/bundle
// paths and returns up to 5 unique sha256 subject digests, prefixed
// with "sha256:" so they can be pasted directly into --subjects.
// Best-effort: unreadable paths are silently skipped (the caller falls
// back to the no-candidates error variant).
func candidateSubjectsFromEnvelopes(paths []string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, path := range paths {
		envs, err := loadEnvelopesBestEffort(path)
		if err != nil {
			continue
		}
		for _, env := range envs {
			for s := range extractSubjectDigests(env) {
				key := "sha256:" + s
				if _, dup := seen[key]; dup {
					continue
				}
				seen[key] = struct{}{}
				out = append(out, key)
				if len(out) >= 5 {
					return out
				}
			}
		}
	}
	return out
}

// loadEnvelopesBestEffort attempts to read DSSE envelopes from a path,
// trying first as a bundle (tar.gz) and falling back to a single
// envelope JSON. Returns nil + no error if neither shape parses —
// callers use this for hint-extraction and shouldn't treat unreadable
// inputs as fatal. Used by the no-subjects error path to surface
// candidate subjects to the operator without requiring jq surgery.
func loadEnvelopesBestEffort(path string) ([]dsse.Envelope, error) {
	if env, err := loadEnvelopeFromFile(path); err == nil && len(env.Payload) > 0 {
		return []dsse.Envelope{env}, nil
	}
	f, err := os.Open(path) //nolint:gosec // G304: path is from --attestations / --bundle CLI flag
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	r, err := bundle.Read(f)
	if err != nil {
		return nil, err
	}
	envs, err := r.Envelopes()
	if err != nil {
		return nil, err
	}
	return envs, nil
}

// extractSubjectDigests pulls the set of sha256 subject digests from
// an envelope's in-toto payload. Returns an empty map if the payload
// isn't a Statement (e.g. raw VSA, predicate-only envelope) — same
// best-effort contract as loadEnvelopesBestEffort.
func extractSubjectDigests(env dsse.Envelope) map[string]struct{} {
	out := map[string]struct{}{}
	if len(env.Payload) == 0 {
		return out
	}
	var stmt struct {
		Subject []struct {
			Digest map[string]string `json:"digest"`
		} `json:"subject"`
	}
	if err := json.Unmarshal(env.Payload, &stmt); err != nil {
		return out
	}
	for _, s := range stmt.Subject {
		if h, ok := s.Digest["sha256"]; ok && h != "" {
			out[h] = struct{}{}
		}
	}
	return out
}

// loadEnvelopeFromFile reads a DSSE envelope from path. Used by verify in
// preference to source.MemorySource.LoadFile when we also need the raw
// envelope (for --output-bundle accounting).
// parsePEMCerts decodes EVERY PEM CERTIFICATE block in data. Unlike
// cryptoutil.TryParseCertificate (which returns only the first cert), this is
// used for the policy-trust file flags, whose files routinely carry a full
// chain (e.g. the platform's fulcio-roots.pem / tsa-chain.pem each hold a CA
// plus the self-signed Root). Non-CERTIFICATE blocks are skipped. Returns an
// error only when a CERTIFICATE block fails to parse or none is found.
func parsePEMCerts(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for rest := data; len(rest) > 0; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != pemTypeCertificate {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate: %w", err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("no PEM CERTIFICATE block found")
	}
	return certs, nil
}

// splitPEMCertsBySelfSigned parses every cert in a PEM bundle and buckets it by
// self-signedness: a self-signed cert (subject == issuer) is a trust-anchor
// ROOT, everything else is an INTERMEDIATE. This is the same split the
// discovered-trust path (PolicyCARootsPEM) applies, lifted here so an explicit
// --policy-ca-roots file holding a full chain (Fulcio CA + Root CA) anchors
// correctly instead of treating the intermediate as a root.
func splitPEMCertsBySelfSigned(data []byte) (roots, intermediates []*x509.Certificate, err error) {
	certs, err := parsePEMCerts(data)
	if err != nil {
		return nil, nil, err
	}
	for _, cert := range certs {
		if bytes.Equal(cert.RawSubject, cert.RawIssuer) {
			roots = append(roots, cert)
		} else {
			intermediates = append(intermediates, cert)
		}
	}
	return roots, intermediates, nil
}

func loadEnvelopeFromFile(path string) (dsse.Envelope, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: path is from --attestations CLI flag
	if err != nil {
		return dsse.Envelope{}, err
	}
	var env dsse.Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return dsse.Envelope{}, fmt.Errorf("decode envelope: %w", err)
	}
	return env, nil
}

// loadEnvelopesFromBundle decompresses a cilock bundle from path, loads every
// envelope into memSource using a synthetic reference, and returns the slice
// for --output-bundle accounting.
func loadEnvelopesFromBundle(path string, memSource *source.MemorySource) ([]dsse.Envelope, error) {
	f, err := os.Open(path) //nolint:gosec // G304: path is from --bundle CLI flag
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	r, err := bundle.Read(f)
	if err != nil {
		return nil, err
	}
	envs, err := r.Envelopes()
	if err != nil {
		return nil, err
	}

	for i, env := range envs {
		ref := fmt.Sprintf("%s#%d", path, i)
		if err := memSource.LoadEnvelope(ref, env); err != nil {
			if _, dup := err.(source.ErrDuplicateReference); dup {
				continue
			}
			// A bundle may contain non-collection envelopes (raw VSA,
			// SLSA provenance, inclusion-proof) that envelopeToCollectionEnvelope
			// rejects. Skip — the policy engine picks them up via
			// SearchByPredicateType.
			log.Debugf("bundle %s: skipping envelope %d: %v", path, i, err)
			continue
		}
	}
	return envs, nil
}

// writeOutputBundle assembles the loaded explicit + Archivista-fetched
// envelopes into a single tar.gz bundle at path. Source/sourceURL are
// recorded in the manifest for downstream forensics.
func writeOutputBundle(path string, subjects []string, sourceKind, sourceURL string, loaded, archivistaFetched []dsse.Envelope) error {
	f, err := os.Create(path) //nolint:gosec // G304: path is from --output-bundle CLI flag
	if err != nil {
		return fmt.Errorf("create bundle file: %w", err)
	}

	w := bundle.NewWriter(f)
	w.SetSource(sourceKind, sourceURL)
	w.SetSubjects(subjects)

	for _, env := range loaded {
		if err := w.Add(env); err != nil {
			_ = f.Close()
			return fmt.Errorf("add loaded envelope: %w", err)
		}
	}
	for _, env := range archivistaFetched {
		if err := w.Add(env); err != nil {
			_ = f.Close()
			return fmt.Errorf("add archivista envelope: %w", err)
		}
	}

	if err := w.Close(); err != nil {
		_ = f.Close()
		return fmt.Errorf("close bundle: %w", err)
	}
	return f.Close()
}

// adoptPositionalArtifact maps `cilock verify <path>` onto the artifact flags:
// a regular file becomes --artifactfile (its sha256 subject is computed later
// in runVerify, with a loud provenance line), a directory becomes
// --directory-path (tree subject). Explicit flags win — a positional arg
// alongside either flag is a usage error, never silently ignored. A path that
// does not exist fails immediately; if it LOOKS like a digest the error points
// at --subjects, since digests are never accepted positionally.
func adoptPositionalArtifact(vo *options.VerifyOptions, arg string) error {
	if vo.ArtifactFilePath != "" || vo.ArtifactDirectoryPath != "" {
		return fmt.Errorf("artifact given both positionally (%q) and via --artifactfile/--directory-path; use one", arg)
	}
	info, statErr := os.Stat(arg)
	switch {
	case statErr != nil:
		if isValidHexDigest(arg) {
			return fmt.Errorf("artifact path %q does not exist; digests are not accepted positionally — to verify by digest pass --subjects (e.g. --subjects sha256:<64-hex>): %w", arg, statErr)
		}
		return fmt.Errorf("artifact path %q: %w", arg, statErr)
	case info.IsDir():
		vo.ArtifactDirectoryPath = arg
	default:
		vo.ArtifactFilePath = arg
	}
	return nil
}

// subjectDigestAlgorithms maps the algorithm prefixes accepted by
// --subjects to the DigestValue they are stored under, with the exact hex
// length a well-formed digest of that algorithm must have. The declared
// algorithm is honored: "sha1:<gitsha>" is stored as a SHA-1 digest so it can
// match attestation subjects the git attestor records under sha1 (the commit
// hash), instead of being silently mislabeled sha256 and never matching.
var subjectDigestAlgorithms = map[string]struct {
	value  cryptoutil.DigestValue
	hexLen int
}{
	"sha1":   {cryptoutil.DigestValue{Hash: crypto.SHA1, GitOID: false}, 2 * (160 / 8)},
	"sha256": {cryptoutil.DigestValue{Hash: crypto.SHA256, GitOID: false}, 2 * (256 / 8)},
}

// parseSubjectDigest parses one --subjects value into the DigestSet to seed
// verification with and the raw hex recorded for the binding line.
//
// Forms accepted:
//   - "<algo>:<hex>" — the digest is stored under its DECLARED algorithm
//     (sha1 or sha256), with the exact hex length for that algorithm enforced.
//     An unsupported algorithm is a clear error naming the supported set.
//   - bare "<hex>" — backward compatible: stored as sha256, lenient length
//     check (any even-length hex of at least 32 chars), exactly as before.
func parseSubjectDigest(subDigest string) (cryptoutil.DigestSet, string, error) {
	if idx := strings.Index(subDigest, ":"); idx != -1 {
		algo, digestHex := strings.ToLower(subDigest[:idx]), subDigest[idx+1:]
		spec, ok := subjectDigestAlgorithms[algo]
		if !ok {
			return nil, "", fmt.Errorf("unsupported subject digest algorithm %q in %q: supported algorithms are sha1, sha256 (e.g. sha1:<git-commit>, sha256:<hex>)", algo, subDigest)
		}
		if len(digestHex) != spec.hexLen || !isValidHexDigest(digestHex) {
			return nil, "", fmt.Errorf("invalid subject digest %q: a %s digest must be exactly %d hex characters", subDigest, algo, spec.hexLen)
		}
		return cryptoutil.DigestSet{spec.value: digestHex}, digestHex, nil
	}
	// Security: validate that subject digests look like hex-encoded hashes.
	// Accepting arbitrary strings could cause false positive or negative
	// matches against artifact digest sets during policy verification.
	if !isValidHexDigest(subDigest) {
		return nil, "", fmt.Errorf("invalid subject digest %q: must be a hex-encoded hash (e.g. sha256:abc123...)", subDigest)
	}
	return cryptoutil.DigestSet{cryptoutil.DigestValue{Hash: crypto.SHA256, GitOID: false}: subDigest}, subDigest, nil
}

// isValidHexDigest checks whether s looks like a hex-encoded digest, optionally
// prefixed with an algorithm (e.g. "sha256:abcdef0123456789..."). This is a
// lenient check—it accepts any even-length hex string of at least 32 characters
// (128 bits), with or without an algorithm prefix.
func isValidHexDigest(s string) bool {
	hex := s
	if idx := strings.Index(s, ":"); idx != -1 {
		hex = s[idx+1:]
	}
	if len(hex) < 32 || len(hex)%2 != 0 {
		return false
	}
	for _, c := range hex {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
