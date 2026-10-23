// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package options

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"

	platformconfig "github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/spf13/cobra"
)

// Where the platform anchor came from, as verify reports it.
const (
	AnchorSourceLoginSession = "login-session"
	AnchorSourceExplicitPin  = "explicit-pin"

	pemCertificate = "CERTIFICATE"
)

// explicitAnchorPin is the 32-byte root digest the operator pinned with
// --platform-anchor-sha256 or --platform-anchor, nil when neither was given
// (docs/design/planned/verify-explicit-platform-anchor.md). Every malformed
// value is an error: a pin verify cannot read is never "no pin". A flag is a
// pin because it was GIVEN, not because its value is non-empty: an unset shell
// variable expanding to --platform-anchor-sha256="" must refuse, never fall
// back to an unanchored verify.
func (vo *VerifyOptions) explicitAnchorPin(cmd *cobra.Command) ([]byte, error) {
	sha := cmd.Flags().Changed("platform-anchor-sha256") || vo.PlatformAnchorSHA256 != ""
	file := cmd.Flags().Changed("platform-anchor") || vo.PlatformAnchorPath != ""
	switch {
	case sha && file:
		return nil, errors.New("--platform-anchor and --platform-anchor-sha256 both pin the platform root; pass one")
	case sha:
		return parseAnchorDigest(vo.PlatformAnchorSHA256)
	case file:
		if vo.PlatformAnchorPath == "" {
			return nil, errors.New("--platform-anchor was given an empty path; refusing to verify unanchored")
		}
		return rootDigestFromPEMFile(vo.PlatformAnchorPath)
	}
	return nil, nil
}

// parseAnchorDigest accepts exactly 64 lower-case hex characters: the one
// spelling every pin writer records.
func parseAnchorDigest(s string) ([]byte, error) {
	if len(s) != 2*sha256.Size || strings.ToLower(s) != s {
		return nil, fmt.Errorf("--platform-anchor-sha256 %q: want the root certificate's DER SHA-256 as exactly 64 lower-case hex characters, no prefix", s)
	}
	d, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("--platform-anchor-sha256 %q: %w", s, err)
	}
	return d, nil
}

// rootDigestFromPEMFile reads a file that holds exactly one self-signed CA
// certificate and nothing else, and returns its DER SHA-256.
func rootDigestFromPEMFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: operator-supplied --platform-anchor path
	if err != nil {
		return nil, fmt.Errorf("--platform-anchor: %w", err)
	}
	// Over cilockd's MCP tool the caller chooses the path, so no message may
	// carry the file's bytes (a block type, a parser excerpt): only the path
	// and a fixed reason. Otherwise the tool reads files for its caller.
	refuse := func(why string) ([]byte, error) {
		return nil, fmt.Errorf("--platform-anchor %s: %s; want exactly one PEM CERTIFICATE block holding the self-signed platform root", path, why)
	}
	trimmed := bytes.TrimSpace(data)
	// pem.Decode skips a malformed block and returns the next good one, so a
	// lone decoded block does not prove the file held only that block. Exactly
	// one BEGIN and one END line, with nothing before the first or after the
	// decoded block, does (#15083).
	if bytes.Count(trimmed, []byte("-----BEGIN")) != 1 || bytes.Count(trimmed, []byte("-----END")) != 1 {
		return refuse("not exactly one PEM block")
	}
	block, rest := pem.Decode(trimmed)
	switch {
	case block == nil:
		return refuse("no PEM block")
	case len(trimmed) < 5 || !bytes.HasPrefix(trimmed, []byte("-----BEGIN ")):
		return refuse("text before the PEM block")
	case len(bytes.TrimSpace(rest)) != 0:
		return refuse("more than one PEM block, or text after it")
	case block.Type != pemCertificate:
		return refuse("a block that is not a CERTIFICATE")
	case len(block.Headers) != 0:
		return refuse("PEM headers")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return refuse("a CERTIFICATE block that does not parse")
	}
	if !isSelfSignedCA(cert) {
		return refuse("the certificate is not a self-signed CA root")
	}
	sum := sha256.Sum256(cert.Raw)
	return sum[:], nil
}

func isSelfSignedCA(c *x509.Certificate) bool {
	return c.IsCA && bytes.Equal(c.RawSubject, c.RawIssuer) && c.CheckSignatureFrom(c) == nil
}

// applyExplicitAnchor fetches discovery for the platform and anchors on the
// one self-signed root in its trust bundle whose DER SHA-256 equals pin. It
// returns the discovery snapshot it judged so the session path reuses it
// rather than fetching a second, possibly different, document. Any failure is
// an error and leaves no anchor.
func (vo *VerifyOptions) applyExplicitAnchor(pin []byte) (*platformconfig.Discovery, error) {
	disc, err := platformconfig.Discover(vo.PlatformURL)
	if err != nil {
		return nil, fmt.Errorf("--platform-anchor: cannot check the pin against platform %s: %w", vo.PlatformURL, err)
	}
	if disc == nil || disc.Signing == nil || disc.Signing.TrustBundlePEM == "" {
		return nil, fmt.Errorf("--platform-anchor: platform %s publishes no trust bundle to check the pin against", vo.PlatformURL)
	}
	// Name the pin only when the caller typed it: a digest of a file the
	// caller chose (over cilockd's MCP tool) is derived from that file's bytes.
	label := "the root in --platform-anchor"
	if vo.PlatformAnchorPath == "" {
		label = "sha256:" + hex.EncodeToString(pin)
	}
	root, served, err := pinnedRoot(disc.Signing.TrustBundlePEM, pin, label)
	if err != nil {
		return nil, fmt.Errorf("--platform-anchor: platform %s: %w", vo.PlatformURL, err)
	}
	if root == nil {
		return nil, fmt.Errorf("--platform-anchor: platform %s serves no root matching %s (its roots: %s); "+
			"refusing to verify rather than report the evidence unanchored. Take the digest from a source other than this platform",
			vo.PlatformURL, label, strings.Join(served, ", "))
	}
	vo.PlatformAnchorPEM = pem.EncodeToMemory(&pem.Block{Type: pemCertificate, Bytes: root.Raw})
	vo.PlatformAnchorSource = AnchorSourceExplicitPin
	// The pin authenticates this root and nothing else in the document. A
	// server answering at --platform-url can copy the genuine (public) root
	// beside an altered platform_signer, and that identity gates ALPS 2
	// registration credit (cli isPlatformSigner). So the explicit pin never
	// adopts discovery's signer: without one, registration is not credited.
	vo.PlatformSigner = platformconfig.PlatformSigner{}
	return disc, nil
}

// pinnedRoot returns the self-signed CA in bundle whose DER SHA-256 equals
// pin, compared in constant time, plus the digests of every root it saw. A
// pin naming a certificate that is not a self-signed CA is an error.
func pinnedRoot(bundle string, pin []byte, label string) (*x509.Certificate, []string, error) {
	var served []string
	var match *x509.Certificate
	rest := []byte(bundle)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != pemCertificate {
			continue
		}
		sum := sha256.Sum256(block.Bytes)
		hit := subtle.ConstantTimeCompare(sum[:], pin) == 1
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			if hit {
				return nil, nil, fmt.Errorf("the pinned certificate does not parse: %w", err)
			}
			continue
		}
		if !isSelfSignedCA(cert) {
			if hit {
				return nil, nil, fmt.Errorf("%s names a certificate that is not a self-signed root (%s); pin the root", label, cert.Subject)
			}
			continue
		}
		served = append(served, "sha256:"+hex.EncodeToString(sum[:]))
		if hit {
			match = cert
		}
	}
	return match, served, nil
}

// explicitSignerPin is the platform signer identity the operator pinned with
// --platform-signer-san and --platform-signer-issuer, nil when neither was
// given (docs/design/planned/verify-explicit-signer-pin.md). Both or neither:
// a missing field is never a wildcard. A flag that was given is a pin whatever
// its value, so an empty or whitespace-only one refuses.
func (vo *VerifyOptions) explicitSignerPin(cmd *cobra.Command) (*platformconfig.PlatformSigner, error) {
	san := cmd.Flags().Changed("platform-signer-san") || vo.PlatformSignerSAN != ""
	issuer := cmd.Flags().Changed("platform-signer-issuer") || vo.PlatformSignerIssuer != ""
	switch {
	case !san && !issuer:
		return nil, nil
	case san != issuer:
		return nil, errors.New("--platform-signer-san and --platform-signer-issuer pin one identity together; " +
			"a missing one is never a wildcard, so pass both")
	case strings.TrimSpace(vo.PlatformSignerSAN) == "":
		return nil, errors.New("--platform-signer-san was given an empty value; refusing to verify with no signer pin")
	case strings.TrimSpace(vo.PlatformSignerIssuer) == "":
		return nil, errors.New("--platform-signer-issuer was given an empty value; refusing to verify with no signer pin")
	}
	return &platformconfig.PlatformSigner{SAN: vo.PlatformSignerSAN, Issuer: vo.PlatformSignerIssuer}, nil
}

// applySignerPin makes the pinned identity the platform signer only when the
// discovery snapshot the root pin was checked against publishes exactly that
// identity, byte for byte. Any difference refuses, naming the field; the
// pin is never replaced and never silently dropped.
func (vo *VerifyOptions) applySignerPin(disc *platformconfig.Discovery, pin platformconfig.PlatformSigner) error {
	ps := disc.Signing.PlatformSigner
	switch {
	case ps == nil:
		return fmt.Errorf("--platform-signer-san: platform %s publishes no platform_signer to check the pin against", vo.PlatformURL)
	case ps.SAN != pin.SAN:
		return fmt.Errorf("--platform-signer-san: platform %s names signer SAN %q, not the pinned %q", vo.PlatformURL, ps.SAN, pin.SAN)
	case ps.Issuer != pin.Issuer:
		return fmt.Errorf("--platform-signer-issuer: platform %s names signer issuer %q, not the pinned %q", vo.PlatformURL, ps.Issuer, pin.Issuer)
	}
	vo.PlatformSigner = pin
	vo.PlatformSignerSource = AnchorSourceExplicitPin
	return nil
}
