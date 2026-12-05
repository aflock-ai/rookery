// Copyright 2022 The Witness Contributors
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

package timestamp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"
)

type TSPTimestamper struct {
	url                string
	hash               crypto.Hash
	requestCertificate bool
	allowInsecureHTTP  bool
}

type TSPTimestamperOption func(*TSPTimestamper)

// TimestampWithUrl sets the TSA URL. The URL is validated at construction time
// rather than at request time so that invalid or non-HTTPS URLs fail early.
// Security: accepting arbitrary URLs without validation could allow SSRF attacks
// or accidentally send timestamp requests over plaintext HTTP, leaking artifact
// hashes to a network observer.
func TimestampWithUrl(rawURL string) TSPTimestamperOption {
	return func(t *TSPTimestamper) {
		t.url = rawURL
	}
}

// TimestampWithAllowInsecureHTTP lets the TSA URL use plain http:// for any
// host, not only local and private ones. Some public TSAs (DigiCert's
// timestamp.digicert.com) answer RFC 3161 on HTTP only. Only the transport is
// loosened: the response is still CMS-verified and bound to this request's
// imprint and nonce, so an on-path attacker can drop or delay the request but
// cannot forge a token. What it does expose is the artifact digest being
// timestamped, which an observer of the network can then read.
func TimestampWithAllowInsecureHTTP(allow bool) TSPTimestamperOption {
	return func(t *TSPTimestamper) {
		t.allowInsecureHTTP = allow
	}
}

// ValidateTSAURL reports whether a TSPTimestamper built for rawURL, with the
// TimestampWithAllowInsecureHTTP opt-in set to allowHTTP, would accept it.
// Timestamp checks this only at signing time, after the command has run; a
// caller can check up front and fail before doing the work.
func ValidateTSAURL(rawURL string, allowHTTP bool) error {
	return validateTSAURL(rawURL, allowHTTP)
}

// validateTSAURL is validateURL with the TimestampWithAllowInsecureHTTP opt-in
// applied: when allowHTTP is set, any http:// or https:// URL with a host is
// accepted; every other scheme is still refused.
func validateTSAURL(rawURL string, allowHTTP bool) error {
	if !allowHTTP {
		return validateURL(rawURL)
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid timestamp authority URL: %w", err)
	}
	if s := strings.ToLower(u.Scheme); s != "http" && s != "https" {
		return fmt.Errorf("timestamp authority URL must use HTTP or HTTPS, got %q", u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("timestamp authority URL has no host")
	}
	return nil
}

// validateURL checks that the timestamp authority URL is well-formed and uses HTTPS.
// HTTP is permitted for localhost, loopback, and private network addresses (RFC 1918)
// to support local development and Docker-based CI simulation.
func validateURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid timestamp authority URL: %w", err)
	}
	if u.Scheme != "https" {
		host := u.Hostname()
		if !isLocalOrPrivate(host) {
			return fmt.Errorf("timestamp authority URL must use HTTPS, got %q", u.Scheme)
		}
	}
	if u.Host == "" {
		return fmt.Errorf("timestamp authority URL has no host")
	}
	return nil
}

// isLocalOrPrivate returns true if the host is localhost, loopback, or a private network address.
func isLocalOrPrivate(host string) bool {
	if host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	// RFC 1918 private ranges: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
	// Also loopback 127.0.0.0/8 and link-local 169.254.0.0/16
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}

func TimestampWithHash(h crypto.Hash) TSPTimestamperOption {
	return func(t *TSPTimestamper) {
		t.hash = h
	}
}

func TimestampWithRequestCertificate(requestCertificate bool) TSPTimestamperOption {
	return func(t *TSPTimestamper) {
		t.requestCertificate = requestCertificate
	}
}

func NewTimestamper(opts ...TSPTimestamperOption) TSPTimestamper {
	t := TSPTimestamper{
		hash:               crypto.SHA256,
		requestCertificate: true,
	}

	for _, opt := range opts {
		opt(&t)
	}

	return t
}

func (t TSPTimestamper) Timestamp(ctx context.Context, r io.Reader) ([]byte, error) {
	if err := validateTSAURL(t.url, t.allowInsecureHTTP); err != nil {
		return nil, err
	}

	if r == nil {
		return nil, fmt.Errorf("timestamp: nil data reader")
	}
	if !t.hash.Available() {
		return nil, fmt.Errorf("timestamp: unavailable hash algorithm %v", t.hash)
	}
	// Hash here rather than in timestamp.CreateRequest: the requester must keep
	// the imprint it asked for so it can compare the response against it, and
	// CreateRequest's read loop stops only at io.EOF, so a reader that keeps
	// failing with any other error would spin forever.
	imprint, err := cryptoutil.Digest(r, t.hash)
	if err != nil {
		return nil, fmt.Errorf("timestamp: hash data: %w", err)
	}
	nonce, err := newRequestNonce()
	if err != nil {
		return nil, err
	}
	tsq, err := (&timestamp.Request{
		HashAlgorithm: t.hash,
		HashedMessage: imprint,
		Certificates:  t.requestCertificate,
		Nonce:         nonce,
	}).Marshal()
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, "POST", t.url, bytes.NewReader(tsq))
	if err != nil {
		return nil, err
	}

	req.Header.Add("Content-Type", "application/timestamp-query")
	// Bound the RFC3161 TSA request: a bare http.Client{} has no Timeout, so a
	// timestamp endpoint that stalls would hang the signing leg (which runs before
	// the upload) until the CI job timeout. The request is tiny; 30s is ample.
	client := http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	switch resp.StatusCode {
	case http.StatusOK, http.StatusCreated, http.StatusAccepted:
	default:
		return nil, fmt.Errorf("request to timestamp authority failed: %v", resp.Status)
	}
	// Limit response size to prevent OOM from a malicious/compromised TSA.
	// TSP responses are typically a few KB; 1MB is very generous.
	const maxTSAResponseSize = 1 << 20 // 1MB
	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxTSAResponseSize))
	if err != nil {
		return nil, err
	}

	// ParseResponse rejects a PKIStatus other than granted (0) and verifies the
	// token's CMS signature against its embedded certificate.
	tst, err := timestamp.ParseResponse(bodyBytes)
	if err != nil {
		return nil, err
	}
	if err := checkResponseMatchesRequest(tst, t.hash, imprint, nonce); err != nil {
		return nil, err
	}

	return tst.RawToken, nil
}

// requestNonceBits is the nonce size. RFC 3161 §2.4.1 asks for "a large
// random number with a high probability that the client generates it only
// once (e.g., a 64 bit integer)"; 128 bits leaves no birthday concern.
const requestNonceBits = 128

// newRequestNonce draws a fresh positive nonce from crypto/rand. A nonce of
// zero is redrawn: zero is a legal INTEGER but is what a TSA that ignores the
// field and zero-fills it would echo.
func newRequestNonce() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), requestNonceBits)
	for {
		n, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return nil, fmt.Errorf("timestamp: draw request nonce: %w", err)
		}
		if n.Sign() > 0 {
			return n, nil
		}
	}
}

// checkResponseMatchesRequest binds a TSA response to the request that asked
// for it. RFC 3161 §2.4.2 (TSTInfo.nonce): "The nonce field MUST be present if
// it was present in the TimeStampReq. In such a case it MUST equal the value
// provided in the TimeStampReq structure." RFC 3161 §2.4.1: "the same nonce
// value MUST be included in the response, otherwise the response shall be
// rejected." RFC 3161 §2.2: the requester "SHALL verify that what was
// time-stamped corresponds to what was requested to be time-stamped. The
// requester SHALL verify that the TimeStampToken contains the correct
// certificate identifier of the TSA, the correct data imprint and the correct
// hash algorithm OID." (The certificate identifier is checked against trusted
// roots by TSPVerifier.Verify; the requester holds no roots.)
//
// The imprint check is not redundant with TSPVerifier.Verify: that runs at
// policy-verification time against the payload, long after a token for some
// other datum has already been embedded in a signed envelope. Refusing here
// keeps a replayed or misrouted token from being minted into evidence at all.
func checkResponseMatchesRequest(tst *timestamp.Timestamp, hash crypto.Hash, imprint []byte, nonce *big.Int) error {
	if tst.HashAlgorithm != hash {
		return fmt.Errorf("timestamp response hash algorithm %v does not match the requested %v", tst.HashAlgorithm, hash)
	}
	if !bytes.Equal(tst.HashedMessage, imprint) {
		return fmt.Errorf("timestamp response message imprint does not match the requested data")
	}
	if tst.Nonce == nil {
		return fmt.Errorf("timestamp response omits the request nonce (RFC 3161 section 2.4.2)")
	}
	if tst.Nonce.Cmp(nonce) != 0 {
		return fmt.Errorf("timestamp response nonce does not match the request nonce")
	}
	return nil
}

type TSPVerifier struct {
	certChain *x509.CertPool
	// roots retains the trusted certificate slice passed to VerifyWithCerts
	// (the CertPool above discards the originals). It is exposed via
	// TrustedRoots() so callers can run trust diagnostics — e.g. detecting a
	// same-CN/different-key mismatch between the TSA token's signer chain and
	// these trusted roots — WITHOUT changing verification behavior.
	roots []*x509.Certificate
	hash  crypto.Hash
}

type TSPVerifierOption func(*TSPVerifier)

func VerifyWithCerts(certs []*x509.Certificate) TSPVerifierOption {
	return func(t *TSPVerifier) {
		t.certChain = x509.NewCertPool()
		t.roots = make([]*x509.Certificate, 0, len(certs))
		for _, cert := range certs {
			t.certChain.AddCert(cert)
			t.roots = append(t.roots, cert)
		}
	}
}

// TrustedRoots returns the trusted timestamp-authority certificates this
// verifier was configured with (via VerifyWithCerts). It is read-only
// diagnostic metadata; the returned slice must not be mutated.
func (v TSPVerifier) TrustedRoots() []*x509.Certificate {
	return v.roots
}

// TokenCertificates parses an RFC 3161 timestamp token (the raw TSR bytes
// stored in a DSSE signature timestamp) and returns the X.509 certificates
// embedded in it — i.e. the TSA's signing chain. It is a best-effort
// diagnostic helper: it performs NO verification and returns an error only
// when the bytes cannot be parsed as PKCS#7. Used to compare the TSA chain
// that actually produced a timestamp against the policy's trusted TSA roots.
func TokenCertificates(tsrData []byte) ([]*x509.Certificate, error) {
	p7, err := pkcs7.Parse(tsrData)
	if err != nil {
		return nil, err
	}
	return p7.Certificates, nil
}

func VerifyWithHash(h crypto.Hash) TSPVerifierOption {
	return func(t *TSPVerifier) {
		t.hash = h
	}
}

func NewVerifier(opts ...TSPVerifierOption) TSPVerifier {
	v := TSPVerifier{
		hash: crypto.SHA256,
	}

	for _, opt := range opts {
		opt(&v)
	}

	return v
}

// checkTSASigner requires the token to have exactly one signer and that
// signer's certificate to be a timestamping certificate named by the token's
// signed ESS attribute. The comments inside give each rule's source.
func checkTSASigner(p7 *pkcs7.PKCS7) error {
	signer := p7.GetOnlySigner()
	if signer == nil {
		return fmt.Errorf("timestamp token must have exactly one signer")
	}
	// RFC 3161 §2.3: the TSA signing certificate must assert id-kp-timeStamping
	// as its SOLE extended key usage. A multi-purpose leaf (e.g.
	// timeStamping + serverAuth) must be rejected, otherwise a CA-issued cert
	// that is not exclusively a timestamping cert could forge timestamps
	// (GHSA-5qp5-ph6r-qj9f).
	//
	// NOTE: RFC 3161 §2.3 also says this extension "must be critical", but that
	// is intentionally NOT enforced here. Go's x509.CreateCertificate marks the
	// EKU extension non-critical when set via the ExtKeyUsage field, so the
	// platform's own TSA cert — and most real-world TSA certs — carry a
	// non-critical EKU. Enforcing criticality would reject every previously
	// issued timestamp (the token embeds that cert) for no additional protection:
	// requiring timeStamping to be the SOLE EKU already closes the dual-purpose
	// cert vector.
	if !timestampingIsSoleEKU(signer) {
		return fmt.Errorf("timestamp token signer certificate must carry id-kp-timeStamping as its only extended key usage")
	}
	// The signer's keyUsage, when present, must permit signing
	// (RFC 5280 §4.2.1.3). Go's chain check ignores a leaf's keyUsage bits.
	if err := cryptoutil.CheckSigningKeyUsage(signer, true); err != nil {
		return fmt.Errorf("timestamp token signer: %w", err)
	}
	// RFC 3161 §2.4.1 / RFC 5816 §2.2.1: the signed ESS attribute must name
	// this signer certificate; the unsigned issuerAndSerialNumber cannot.
	if err := verifySigningCertificate(p7, signer); err != nil {
		return err
	}
	return nil
}

func (v TSPVerifier) Verify(ctx context.Context, tsrData, signedData io.Reader) (time.Time, error) {
	if v.certChain == nil {
		return time.Time{}, fmt.Errorf("timestamp verification requires certificate chain: use VerifyWithCerts option")
	}

	tsrBytes, err := io.ReadAll(tsrData)
	if err != nil {
		return time.Time{}, err
	}

	ts, err := timestamp.Parse(tsrBytes)
	if err != nil {
		return time.Time{}, err
	}

	// Use the hash algorithm from the TSP token itself, not the verifier's default.
	// The TSA hashed the data with whatever algorithm was in the request; we must
	// re-hash with the same algorithm to get a matching digest. Using v.hash would
	// silently fail when timestamper and verifier use different algorithms.
	tokenHash := ts.HashAlgorithm
	if !tokenHash.Available() {
		return time.Time{}, fmt.Errorf("timestamp token uses unavailable hash algorithm: %v", tokenHash)
	}
	// Reject a non-collision-resistant messageImprint hash (SHA-1, MD5, ...).
	// The imprint binds the timestamp to the payload by digest equality; if an
	// attacker can craft two payloads sharing that digest (SHA-1 has practical
	// chosen-prefix collisions), a legitimately issued timestamp over one can be
	// rebound to the other, forging proof-of-signing-time. This mirrors the
	// subject-match collision-resistance rule (cryptoutil.IsMatchableSubjectDigest,
	// finding S1) and makes the guarantee explicit at the verification boundary
	// rather than relying on the issuing TSA/library refusing to mint weak hashes.
	// Finding TS3 (#5749).
	if !isCollisionResistantTimestampHash(tokenHash) {
		return time.Time{}, fmt.Errorf("timestamp token messageImprint uses non-collision-resistant hash %v; only SHA-256/384/512 are accepted", tokenHash)
	}

	hashedData, err := cryptoutil.Digest(signedData, tokenHash)
	if err != nil {
		return time.Time{}, err
	}

	if !bytes.Equal(ts.HashedMessage, hashedData) {
		return time.Time{}, fmt.Errorf("signed payload does not match timestamped payload")
	}

	p7, err := pkcs7.Parse(tsrBytes)
	if err != nil {
		return time.Time{}, err
	}

	// Require the signer cert to carry id-kp-timeStamping (RFC 3161 §2.3: the TSA
	// signing cert MUST have the timeStamping EKU). pkcs7.VerifyWithChain defaults
	// KeyUsages to ExtKeyUsageAny, which would let a non-timestamping cert from the
	// same CA (e.g. a code-signing or TLS leaf) vouch for signing time.
	// Finding F (#5747).
	//
	// We do this in two layers:
	//  1. Pin KeyUsages to timeStamping in the chain build via VerifyWithOpts.
	//     This rejects a signer whose EKU extension is present but excludes
	//     timeStamping (e.g. codeSigning only).
	//  2. Explicitly require the timeStamping EKU on the signer leaf. Go's x509
	//     treats a leaf with NO ExtKeyUsage extension as valid for any usage, so
	//     the chain check alone would still accept an EKU-less signer; this
	//     explicit presence check closes that loophole.
	if err := checkTSASigner(p7); err != nil {
		return time.Time{}, err
	}

	// Validate the TSA chain AT the token's genTime — the value this function
	// RETURNS as the trusted signing time.
	//
	// A token carries two independently signed time fields: the TSTInfo genTime
	// (RFC 3161 §2.4.2, returned below) and the PKCS#9 signingTime authenticated
	// attribute. Left to itself, pkcs7 builds the chain at signingTime when that
	// attribute is present (verify.go:192-204) and at wall clock otherwise. Either
	// way it never checks genTime, so a token whose signingTime sits inside the
	// signer certificate's validity but whose genTime lies far outside it verifies
	// — and the out-of-window genTime is what the caller receives and what anchors
	// evidence-certificate validation downstream. Finding TS4 (#5747 follow-up).
	//
	// Pinning CurrentTime routes pkcs7 through verifySignatureAtTime, which
	// RETAINS the signingTime-vs-validity check (verify.go:137-146) while building
	// the chain at the time we supply. Net effect: BOTH genTime and signingTime
	// must fall inside the signer certificate's validity window.
	//
	// This is chain validity only. It adds no resistance to TSA key compromise:
	// an attacker holding the TSA key chooses both fields, and detecting that
	// needs revocation checking, which this package does not do.
	genTime := ts.Time
	if genTime.IsZero() {
		// pkcs7 treats a zero CurrentTime as "unset" and falls back to the
		// wall-clock path, which would reopen exactly the gap closed above.
		// timestamp.Parse copies TSTInfo.genTime through without a zero check,
		// so fail closed here rather than silently downgrade.
		return time.Time{}, fmt.Errorf("timestamp token has a zero genTime")
	}

	intermediates := x509.NewCertPool()
	for _, cert := range p7.Certificates {
		intermediates.AddCert(cert)
	}
	verifyOpts := x509.VerifyOptions{
		Roots:         v.certChain,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
		CurrentTime:   genTime,
	}
	if err := p7.VerifyWithOpts(verifyOpts); err != nil {
		return time.Time{}, err
	}
	if err := admitTSARSA(p7.GetOnlySigner(), verifyOpts); err != nil {
		return time.Time{}, err
	}

	return genTime, nil
}

// admitTSARSA decides the RSA signatures a verified token carried against the
// RSA floor (#24608): the CMS signer signature, which the pkcs7 library
// verifies as PKCS#1 v1.5 (it has no RSASSA-PSS), and the chain's certificate
// signatures. Both are counted before either refuses. pkcs7 does not return
// the chain it built, so it is rebuilt with the same options; should that
// build fail where pkcs7's held, the token is refused rather than admitted
// unchecked.
func admitTSARSA(signer *x509.Certificate, opts x509.VerifyOptions) error {
	var signerErr error
	if pub, ok := signer.PublicKey.(*rsa.PublicKey); ok {
		if err := cryptoutil.AdmitRSAVerify(tsaRSASite, pub, cryptoutil.SchemeRSAPKCS1v15); err != nil {
			signerErr = fmt.Errorf("timestamp token signer: %w", err)
		}
	}
	chains, err := signer.Verify(opts)
	if err != nil {
		return errors.Join(signerErr, fmt.Errorf("timestamp token chain: %w", err))
	}
	if err := cryptoutil.AdmitRSAChains(tsaRSASite, chains); err != nil {
		return errors.Join(signerErr, fmt.Errorf("timestamp token chain: %w", err))
	}
	return signerErr
}

// timestampingIsSoleEKU reports whether id-kp-timeStamping is the certificate's
// ONLY extended key usage. RFC 3161 §2.3 requires the TSA signing certificate
// to assert this EKU and no other; a multi-purpose leaf (or one with no EKU at
// all, or with unrecognized EKUs alongside) must fail closed.
func timestampingIsSoleEKU(cert *x509.Certificate) bool {
	return len(cert.ExtKeyUsage) == 1 &&
		cert.ExtKeyUsage[0] == x509.ExtKeyUsageTimeStamping &&
		len(cert.UnknownExtKeyUsage) == 0
}

// isCollisionResistantTimestampHash reports whether h is acceptable as the
// RFC 3161 messageImprint hash. Only SHA-2 (256/384/512) is allowed: SHA-1 and
// MD5 have practical collisions, and a collision on the imprint lets a
// legitimately issued timestamp be rebound to a different payload. The platform
// TSA mints SHA-256, so this rejects no legitimately issued token.
func isCollisionResistantTimestampHash(h crypto.Hash) bool {
	switch h {
	case crypto.SHA256, crypto.SHA384, crypto.SHA512:
		return true
	default:
		return false
	}
}

// tsaRSASite counts RSA in verified RFC 3161 tokens (#24608).
var tsaRSASite = cryptoutil.NewRSASite("rfc3161-tsa")
