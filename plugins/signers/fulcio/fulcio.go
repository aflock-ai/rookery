// Copyright 2023 The Witness Contributors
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

package fulcio

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/aflock-ai/rookery/attestation/signer"
	fulciopb "github.com/sigstore/fulcio/pkg/generated/protobuf"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/oauthflow"
	"golang.org/x/oauth2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"gopkg.in/go-jose/go-jose.v2/jwt"
)

func init() { //nolint:funlen,gocognit // a flat list of option setters
	signer.Register("fulcio", func() signer.SignerProvider { return New() },
		registry.StringConfigOption(
			"url",
			"Fulcio address to sign with",
			"",
			func(sp signer.SignerProvider, fulcioUrl string) (signer.SignerProvider, error) {
				fsp, ok := sp.(FulcioSignerProvider)
				if !ok {
					return sp, fmt.Errorf("provided signer provider is not a fulcio signer provider")
				}

				WithFulcioURL(fulcioUrl)(&fsp)
				return fsp, nil
			},
		),
		registry.StringConfigOption(
			"oidc-issuer",
			"OIDC issuer to use for authentication",
			"",
			func(sp signer.SignerProvider, oidcIssuer string) (signer.SignerProvider, error) {
				fsp, ok := sp.(FulcioSignerProvider)
				if !ok {
					return sp, fmt.Errorf("provided signer provider is not a fulcio signer provider")
				}

				WithOidcIssuer(oidcIssuer)(&fsp)
				return fsp, nil
			},
		),
		registry.StringConfigOption(
			"oidc-client-id",
			"OIDC client ID to use for authentication",
			"",
			func(sp signer.SignerProvider, oidcClientID string) (signer.SignerProvider, error) {
				fsp, ok := sp.(FulcioSignerProvider)
				if !ok {
					return sp, fmt.Errorf("provided signer provider is not a fulcio signer provider")
				}

				WithOidcClientID(oidcClientID)(&fsp)
				return fsp, nil
			},
		),
		registry.StringConfigOption(
			"token",
			"Raw token string to use for authentication to fulcio (cannot be used in conjunction with --fulcio-token-path)",
			"",
			func(sp signer.SignerProvider, token string) (signer.SignerProvider, error) {
				fsp, ok := sp.(FulcioSignerProvider)
				if !ok {
					return sp, fmt.Errorf("provided signer provider is not a fulcio signer provider")
				}

				WithToken(token)(&fsp)
				return fsp, nil
			},
		),
		registry.StringConfigOption(
			"oidc-redirect-url",
			"OIDC redirect URL (Optional). The default oidc-redirect-url is 'http://localhost:0/auth/callback'.",
			"",
			func(sp signer.SignerProvider, oidcRedirectUrl string) (signer.SignerProvider, error) {
				fsp, ok := sp.(FulcioSignerProvider)
				if !ok {
					return sp, fmt.Errorf("provided signer provider is not a fulcio signer provider")
				}

				WithOidcRedirectUrl(oidcRedirectUrl)(&fsp)
				return fsp, nil
			},
		),
		registry.StringConfigOption(
			"token-path",
			"Path to the file containing a raw token to use for authentication to fulcio (cannot be used in conjunction with --fulcio-token)",
			"",
			func(sp signer.SignerProvider, tokenPath string) (signer.SignerProvider, error) {
				fsp, ok := sp.(FulcioSignerProvider)
				if !ok {
					return sp, fmt.Errorf("provided signer provider is not a fulcio signer provider")
				}

				WithTokenPath(tokenPath)(&fsp)
				return fsp, nil
			},
		),
		registry.StringConfigOption(
			"token-env",
			"On GitLab CI, the id_tokens variable holding the Fulcio token (aud: sigstore); defaults to "+DefaultGitLabOIDCVariable,
			"",
			func(sp signer.SignerProvider, tokenEnv string) (signer.SignerProvider, error) {
				fsp, ok := sp.(FulcioSignerProvider)
				if !ok {
					return sp, fmt.Errorf("provided signer provider is not a fulcio signer provider")
				}

				WithTokenEnv(tokenEnv)(&fsp)
				return fsp, nil
			},
		),
		registry.StringConfigOption(
			"oidc-login-hint",
			"Interactive OIDC only: the expected signer's email, sent to the issuer as the OIDC login_hint (a hint; it does not constrain who signs)",
			"",
			func(sp signer.SignerProvider, hint string) (signer.SignerProvider, error) {
				fsp, ok := sp.(FulcioSignerProvider)
				if !ok {
					return sp, fmt.Errorf("provided signer provider is not a fulcio signer provider")
				}

				WithOidcLoginHint(hint)(&fsp)
				return fsp, nil
			},
		),
		registry.DurationConfigOption(
			"oidc-browser-wait",
			"Interactive OIDC only: how long to wait for the browser sign-in, failing with no out-of-band code prompt when it runs out. 0 keeps sigstore's flow (120s, then a code prompt)",
			0,
			func(sp signer.SignerProvider, wait time.Duration) (signer.SignerProvider, error) {
				fsp, ok := sp.(FulcioSignerProvider)
				if !ok {
					return sp, fmt.Errorf("provided signer provider is not a fulcio signer provider")
				}
				if wait < 0 {
					return sp, fmt.Errorf("oidc-browser-wait must not be negative, got %s", wait)
				}

				WithOidcBrowserWait(wait)(&fsp)
				return fsp, nil
			},
		),
		registry.StringConfigOption(
			"key-type",
			"Curve of the fresh key the Fulcio leaf certifies: p256 (default) or p384. p384 is the interim step after the 2026-12 NSA advisory and needs a Fulcio that admits P-384 keys; a key given by the caller must still be P-256",
			"",
			func(sp signer.SignerProvider, keyType string) (signer.SignerProvider, error) {
				fsp, ok := sp.(FulcioSignerProvider)
				if !ok {
					return sp, fmt.Errorf("provided signer provider is not a fulcio signer provider")
				}
				if _, err := ephemeralAlgorithm(keyType); err != nil {
					return sp, err
				}

				WithKeyType(keyType)(&fsp)
				return fsp, nil
			},
		),
		registry.BoolConfigOption(
			"use-http",
			"Use HTTP/REST API for Fulcio (default: true, works behind any reverse proxy)",
			true,
			func(sp signer.SignerProvider, useHTTP bool) (signer.SignerProvider, error) {
				fsp, ok := sp.(FulcioSignerProvider)
				if !ok {
					return sp, fmt.Errorf("provided signer provider is not a fulcio signer provider")
				}

				WithUseHTTP(useHTTP)(&fsp)
				return fsp, nil
			},
		),
	)
}

// InteractiveCallbackHTML is the page the interactive OIDC flow's localhost
// listener serves once the browser login returns. Empty keeps sigstore's
// default page; cilock sets its own so the tab names the product that asked.
var InteractiveCallbackHTML string

// InteractiveTokenGetter is the token getter the interactive OIDC flow uses
// when the provider sets neither a browser wait nor a login hint.
func InteractiveTokenGetter() oauthflow.TokenGetter {
	return FulcioSignerProvider{}.interactiveTokenGetter()
}

// interactiveTokenGetter picks the interactive flow. With OidcBrowserWait set
// (cilock --human) it is BrowserLoginTokenGetter: that wait, no out-of-band
// fallback. Otherwise it is sigstore's getter with sigstore's defaults, plus
// the login hint through its ExtraAuthURLParams when one is set.
func (fsp FulcioSignerProvider) interactiveTokenGetter() oauthflow.TokenGetter {
	if fsp.OidcBrowserWait > 0 {
		page := InteractiveCallbackHTML
		if page == "" {
			page = oauthflow.DefaultIDTokenGetter.HTMLPage
		}
		return &BrowserLoginTokenGetter{HTMLPage: page, Wait: fsp.OidcBrowserWait, LoginHint: fsp.OidcLoginHint}
	}
	if InteractiveCallbackHTML == "" && fsp.OidcLoginHint == "" {
		return oauthflow.DefaultIDTokenGetter
	}
	g := &oauthflow.InteractiveIDTokenGetter{HTMLPage: InteractiveCallbackHTML}
	if g.HTMLPage == "" {
		g.HTMLPage = oauthflow.DefaultIDTokenGetter.HTMLPage
	}
	if fsp.OidcLoginHint != "" {
		g.ExtraAuthURLParams = []oauth2.AuthCodeOption{oauth2.SetAuthURLParam("login_hint", fsp.OidcLoginHint)}
	}
	return g
}

type FulcioSignerProvider struct {
	FulcioURL       string
	OidcIssuer      string
	OidcClientID    string
	Token           string
	TokenPath       string
	OidcRedirectUrl string
	UseHTTP         bool
	// TokenEnv names the GitLab id_tokens variable; "" means DefaultGitLabOIDCVariable.
	TokenEnv string
	// OidcLoginHint is sent as the OIDC login_hint on the interactive flow.
	OidcLoginHint string
	// OidcBrowserWait, when positive, selects BrowserLoginTokenGetter for the
	// interactive flow; zero keeps sigstore's.
	OidcBrowserWait time.Duration
	// SessionKey, when set, is the ALPS 2 session key the leaf must certify
	// (WithSessionKey). Nil means a fresh ephemeral key.
	SessionKey *ecdsa.PrivateKey
	// Key, when set, is the key the leaf must certify (WithSigner), for a key
	// that cannot be exported, such as the node's TPM key. It takes precedence
	// over SessionKey. Its public key must be ECDSA P-256.
	Key crypto.Signer
	// keyGiven records that WithSigner was applied, so a nil signer is an
	// error and never a quiet fall back to another key.
	keyGiven bool
	// KeyType is the curve of the fresh key when neither Key nor SessionKey
	// is set: "" or "p256" for P-256, "p384" for P-384 (WithKeyType).
	KeyType string
}

// WithKeyType picks the curve of the fresh key the leaf certifies: "p256"
// (the default) or "p384". It has no effect when WithSigner or WithSessionKey
// supplies the key.
func WithKeyType(keyType string) Option {
	return func(fsp *FulcioSignerProvider) {
		fsp.KeyType = keyType
	}
}

// keyTypeAlgorithms maps a key type to the algorithm registry id whose curve
// the fresh key is made on.
var keyTypeAlgorithms = map[string]string{
	"":     "ecdsa-p256-sha256",
	"p256": "ecdsa-p256-sha256",
	"p384": "ecdsa-p384-sha384",
}

// ephemeralAlgorithm returns the registry entry for a key type; an unknown
// key type is refused.
func ephemeralAlgorithm(keyType string) (cryptoutil.Algorithm, error) {
	id, ok := keyTypeAlgorithms[keyType]
	if !ok {
		return cryptoutil.Algorithm{}, fmt.Errorf("fulcio: unknown key type %q: want p256 or p384", keyType)
	}
	a, ok := cryptoutil.LookupAlgorithm(id)
	if !ok || a.Curve() == nil {
		return cryptoutil.Algorithm{}, fmt.Errorf("fulcio: key type %q names %s, which the algorithm registry has no curve for", keyType, id)
	}
	return a, nil
}

func WithTokenEnv(name string) Option {
	return func(fsp *FulcioSignerProvider) {
		fsp.TokenEnv = name
	}
}

type Option func(*FulcioSignerProvider)

func WithFulcioURL(url string) Option {
	return func(fsp *FulcioSignerProvider) {
		fsp.FulcioURL = url
	}
}

func WithOidcIssuer(oidcIssuer string) Option {
	return func(fsp *FulcioSignerProvider) {
		fsp.OidcIssuer = oidcIssuer
	}
}

func WithOidcClientID(oidcClientID string) Option {
	return func(fsp *FulcioSignerProvider) {
		fsp.OidcClientID = oidcClientID
	}
}

func WithToken(tokenOption string) Option {
	return func(fsp *FulcioSignerProvider) {
		fsp.Token = tokenOption
	}
}

func WithOidcLoginHint(hint string) Option {
	return func(fsp *FulcioSignerProvider) {
		fsp.OidcLoginHint = hint
	}
}

func WithOidcBrowserWait(wait time.Duration) Option {
	return func(fsp *FulcioSignerProvider) {
		fsp.OidcBrowserWait = wait
	}
}

func WithOidcRedirectUrl(oidcRedirectUrl string) Option {
	return func(fsp *FulcioSignerProvider) {
		fsp.OidcRedirectUrl = oidcRedirectUrl
	}
}

func WithTokenPath(tokenPathOption string) Option {
	return func(fsp *FulcioSignerProvider) {
		fsp.TokenPath = tokenPathOption
	}
}

func WithUseHTTP(useHTTP bool) Option {
	return func(fsp *FulcioSignerProvider) {
		fsp.UseHTTP = useHTTP
	}
}

func New(opts ...Option) FulcioSignerProvider {
	fsp := FulcioSignerProvider{}
	for _, opt := range opts {
		opt(&fsp)
	}

	return fsp
}

func (fsp FulcioSignerProvider) Signer(ctx context.Context) (cryptoutil.Signer, error) { //nolint:gocognit,gocyclo,funlen
	// Parse the Fulcio URL to extract its components
	u, err := url.Parse(fsp.FulcioURL)
	if err != nil {
		return nil, err
	}

	// Get the scheme, default to HTTPS if not present
	scheme := u.Scheme
	if scheme == "" {
		scheme = "https"
	}

	// Get the port, default to 443
	port := 443
	if u.Port() != "" {
		p, err := strconv.Atoi(u.Port())
		if err != nil {
			return nil, fmt.Errorf("invalid port in Fulcio URL: %s", u.Port())
		}
		port = p
	}

	// Get the host, return an error if not present
	if u.Host == "" {
		return nil, errors.New("fulcio URL must include a host")
	}

	// Make insecure true only if the scheme is HTTP
	isInsecure := scheme == "http"

	if (fsp.keyGiven || fsp.Key != nil) && isNilSigner(fsp.Key) {
		return nil, errors.New("fulcio: WithSigner was given no signer")
	}
	var key crypto.Signer
	switch {
	case fsp.Key != nil:
		key = fsp.Key
	case fsp.SessionKey != nil:
		key = fsp.SessionKey
	default:
		alg, err := ephemeralAlgorithm(fsp.KeyType)
		if err != nil {
			return nil, err
		}
		ek, err := ecdsa.GenerateKey(alg.Curve(), rand.Reader)
		if err != nil {
			return nil, err
		}
		key = ek
	}
	// A fresh key is on a registry curve by construction. A key the caller
	// gives (a TPM key, an ALPS 2 session key) stays P-256: its other
	// verifiers have not been taught P-384.
	keyPub, ok := key.Public().(*ecdsa.PublicKey)
	if !ok || (keyPub.Curve != elliptic.P256() && (fsp.Key != nil || fsp.SessionKey != nil)) {
		return nil, errors.New("fulcio: the key to certify must be ECDSA P-256")
	}

	var raw string

	switch {
	case fsp.Token == "" && fsp.TokenPath == "" && os.Getenv("GITHUB_ACTIONS") == envTrue:
		tokenURL := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL")
		if tokenURL == "" {
			return nil, errors.New("ACTIONS_ID_TOKEN_REQUEST_URL is not set")
		}

		requestToken := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
		if requestToken == "" {
			return nil, errors.New("ACTIONS_ID_TOKEN_REQUEST_TOKEN is not set")
		}

		log.Infof("Fetching GitHub Actions OIDC token from %s", tokenURL)
		raw, err = fetchToken(tokenURL, requestToken, "sigstore")
		if err != nil {
			return nil, fmt.Errorf("failed to fetch GitHub Actions OIDC token: %w", err)
		}
		log.Debugf("Successfully fetched GitHub Actions OIDC token")
	case fsp.Token == "" && fsp.TokenPath == "" && AmbientCIDetected(os.Getenv):
		// GitLab.com, Buildkite, CircleCI (#9839). Takes precedence over the
		// interactive flow for the same reason the GitHub case does: a CI job
		// has no browser.
		tok, ci, ambientErr := ambientCIToken(ctx, osAmbientSource(), fsp.TokenEnv)
		if ambientErr != nil {
			return nil, ambientErr
		}
		log.Infof("Using the %s job's OIDC token (audience %s)", ci, fulcioAudience)
		raw = tok
	// we want to fail if both flags used (they're mutually exclusive)
	case fsp.TokenPath != "" && fsp.Token != "":
		return nil, errors.New("only one of --fulcio-token-path or --fulcio-raw-token can be used")
	case fsp.Token != "" && fsp.TokenPath == "":
		raw = fsp.Token
	case fsp.TokenPath != "" && fsp.Token == "":
		f, err := os.ReadFile(fsp.TokenPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read fulcio token from filepath %s: %w", fsp.TokenPath, err)
		}

		raw = string(f)
	case fsp.Token == "" && fsp.OidcIssuer != "":
		// Interactive OIDC: opens a browser and listens on a localhost
		// callback. The trigger is an explicit --signer-fulcio-oidc-issuer
		// flag, not stdin's TTY-ness — agentic flows where an agent
		// launches cilock and a human completes browser auth in their
		// own session need this to work even when stdin isn't a terminal.
		log.Infof("Starting interactive OIDC flow (issuer=%s, client=%s) — a browser window will open for human approval", fsp.OidcIssuer, fsp.OidcClientID)
		tok, err := oauthflow.OIDConnect(fsp.OidcIssuer, fsp.OidcClientID, "", fsp.OidcRedirectUrl, fsp.interactiveTokenGetter())
		if err != nil {
			return nil, fmt.Errorf("interactive OIDC flow failed: %w", err)
		}
		raw = tok.RawString
	default:
		return nil, errors.New("no token provided: set --signer-fulcio-token, --signer-fulcio-token-path, or --signer-fulcio-oidc-issuer (interactive)")
	}

	var certResp *fulciopb.SigningCertificate
	if fsp.UseHTTP { //nolint:nestif
		log.Info("Requesting signing certificate from Fulcio using HTTP")
		certResp, err = getCertHTTP(ctx, key, fsp.FulcioURL, raw)
		if err != nil {
			return nil, fmt.Errorf("failed to obtain certificate from Fulcio: %w", err)
		}
	} else {
		conn, err := newClient(scheme+"://"+u.Host, port, isInsecure)
		if err != nil {
			return nil, err
		}
		// The connection exists for this one certificate. A long-running
		// caller that builds a signer per job (judge-api signs every
		// server-minted attestation this way) otherwise keeps every
		// ClientConn's goroutines alive for the life of the process.
		defer func() { _ = conn.Close() }()
		log.Infof("Requesting signing certificate from Fulcio at %s", scheme+"://"+u.Host)
		certResp, err = getCert(ctx, key, fulciopb.NewCAClient(conn), raw)
		if err != nil {
			return nil, fmt.Errorf("failed to obtain certificate from Fulcio: %w", err)
		}
	}
	log.Debugf("Successfully received certificate response from Fulcio")

	var chain *fulciopb.CertificateChain

	switch cert := certResp.Certificate.(type) {
	case *fulciopb.SigningCertificate_SignedCertificateDetachedSct:
		chain = cert.SignedCertificateDetachedSct.GetChain()
	case *fulciopb.SigningCertificate_SignedCertificateEmbeddedSct:
		chain = cert.SignedCertificateEmbeddedSct.GetChain()
	default:
		return nil, fmt.Errorf("unexpected certificate type in Fulcio response: %T", certResp.Certificate)
	}

	if chain == nil {
		return nil, errors.New("no certificate chain in Fulcio response")
	}

	certs := chain.Certificates

	var intermediateCerts []*x509.Certificate
	var leafCert *x509.Certificate

	for i, certPEM := range certs {
		certDER, _ := pem.Decode([]byte(certPEM))
		if certDER == nil {
			return nil, fmt.Errorf("failed to decode PEM block for certificate %d/%d", i+1, len(certs))
		}

		cert, err := x509.ParseCertificate(certDER.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse certificate %d/%d: %w", i+1, len(certs), err)
		}

		if cert.IsCA {
			intermediateCerts = append(intermediateCerts, cert)
		} else {
			leafCert = cert
		}
	}

	if leafCert == nil {
		return nil, errors.New("no leaf certificate found in Fulcio response")
	}
	if pub, ok := leafCert.PublicKey.(*ecdsa.PublicKey); (fsp.SessionKey != nil || fsp.Key != nil) && (!ok || !pub.Equal(keyPub)) {
		return nil, errors.New("the Fulcio leaf does not certify the session key it was requested for")
	}

	signer, err := cryptoutil.NewX509Signer(newCryptoSignerAdapter(key, keyPub), leafCert, intermediateCerts, nil)
	if err != nil {
		return nil, err
	}

	return signer, nil
}

// fulcioCertRequestTimeout bounds EACH gRPC CreateSigningCertificate attempt.
// It matches the 30s the HTTP path's http.Client already uses (getCertHTTP).
// A package var (not a const) so tests can shrink it to assert the deadline
// fires without waiting the real 30s. NOT operator-tunable by design — the
// keyless signing budget is an implementation detail, not a knob.
var fulcioCertRequestTimeout = 30 * time.Second

func getCert(ctx context.Context, key crypto.Signer, fc fulciopb.CAClient, token string) (*fulciopb.SigningCertificate, error) { //nolint:gocognit,gocyclo,funlen
	// Validate token format before parsing
	if token == "" {
		return nil, errors.New("empty token provided to getCert")
	}

	if !strings.Contains(token, ".") {
		return nil, fmt.Errorf("invalid token format: token does not appear to be a JWT (missing dots)")
	}

	t, err := jwt.ParseSigned(token)
	if err != nil {
		// Check if the error is due to invalid JSON in the token
		if strings.Contains(err.Error(), "invalid character") {
			return nil, fmt.Errorf("failed to parse JWT token: invalid JSON in token payload - %w. This may indicate the OIDC token endpoint returned an error response instead of a token", err)
		}
		return nil, fmt.Errorf("failed to parse jwt token for fulcio: %w", err)
	}

	var claims struct {
		jwt.Claims
		Email   string `json:"email"`
		Subject string `json:"sub"`
	}

	if err := t.UnsafeClaimsWithoutVerification(&claims); err != nil {
		return nil, fmt.Errorf("failed to extract claims from JWT token: %w", err)
	}

	var tok *oauthflow.OIDCIDToken

	if claims.Email != "" {
		tok = &oauthflow.OIDCIDToken{
			RawString: token,
			Subject:   claims.Email,
		}
		log.Debugf("Using email claim from token: %s", claims.Email)
	} else if claims.Subject != "" {
		tok = &oauthflow.OIDCIDToken{
			RawString: token,
			Subject:   claims.Subject,
		}
		log.Debugf("Using subject claim from token: %s", claims.Subject)
	}

	if tok == nil || tok.Subject == "" {
		return nil, fmt.Errorf("no email or subject claim found in token. Claims: email=%q, subject=%q", claims.Email, claims.Subject)
	}

	proof, err := proveSubject(key, tok.Subject)
	if err != nil {
		return nil, err
	}

	pubBytesPEM, err := cryptoutils.MarshalPublicKeyToPEM(key.Public())
	if err != nil {
		return nil, err
	}

	cscr := &fulciopb.CreateSigningCertificateRequest{
		Credentials: &fulciopb.Credentials{
			Credentials: &fulciopb.Credentials_OidcIdentityToken{
				OidcIdentityToken: token,
			},
		},
		Key: &fulciopb.CreateSigningCertificateRequest_PublicKeyRequest{
			PublicKeyRequest: &fulciopb.PublicKeyRequest{
				PublicKey: &fulciopb.PublicKey{
					Content: string(pubBytesPEM),
				},
				ProofOfPossession: proof,
			},
		},
	}

	// Retry logic with exponential backoff for Fulcio certificate creation.
	const maxRetries = 3
	var lastErr error
	var sc *fulciopb.SigningCertificate

	for attempt := 0; attempt < maxRetries; attempt++ {
		if attempt > 0 {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			// Exponential backoff: 1s, 2s, 4s
			backoff := time.Duration(1<<uint(attempt-1)) * time.Second //nolint:gosec // G115: attempt is bounded by maxRetries=3
			log.Infof("Retrying Fulcio certificate request in %v (attempt %d/%d)", backoff, attempt+1, maxRetries)
			time.Sleep(backoff)
		}

		log.Infof("Requesting signing certificate from Fulcio for subject: %s (attempt %d/%d)", tok.Subject, attempt+1, maxRetries)
		// Bound EACH gRPC attempt with a per-call deadline. grpc.NewClient's
		// dial options do not bound an RPC, and the run context is only
		// signal-cancellable, so a Fulcio endpoint that TCP-accepts then
		// stalls (a wedged replica, a half-open LB connection) would park
		// CreateSigningCertificate forever — the first call never returns, so
		// the retry/backoff below never even engages. That is the CI
		// "20-min hang with no error" at the keyless signing step. A deadline
		// turns the stall into a DeadlineExceeded the retry loop can act on.
		sc, lastErr = func() (*fulciopb.SigningCertificate, error) {
			callCtx, cancel := context.WithTimeout(ctx, fulcioCertRequestTimeout)
			defer cancel()
			return fc.CreateSigningCertificate(callCtx, cscr)
		}()
		if lastErr == nil {
			log.Debugf("Successfully obtained signing certificate from Fulcio")
			break
		}

		log.Errorf("Failed creating signing certificate from Fulcio (attempt %d/%d): %v", attempt+1, maxRetries, lastErr)

		// Use gRPC status codes to determine if error is retryable
		isRetryable := false
		if st, ok := status.FromError(lastErr); ok {
			switch st.Code() {
			case codes.Unauthenticated, codes.PermissionDenied, codes.InvalidArgument:
				log.Debugf("Non-retryable gRPC error: %v", st.Code())
				isRetryable = false
			case codes.Unavailable, codes.DeadlineExceeded:
				isRetryable = true
			}
		} else {
			// Fallback to string matching for non-gRPC errors
			if strings.Contains(lastErr.Error(), "invalid token") ||
				strings.Contains(lastErr.Error(), "unauthorized") ||
				strings.Contains(lastErr.Error(), "permission denied") ||
				strings.Contains(lastErr.Error(), "unauthenticated") {
				log.Debugf("Non-retryable error detected, aborting retry attempts")
				isRetryable = false
			} else {
				isRetryable = true
			}
		}

		if !isRetryable {
			break
		}
	}

	if lastErr != nil {
		// Add more context to common Fulcio errors
		if strings.Contains(lastErr.Error(), "rpc error") {
			return nil, fmt.Errorf("failed to communicate with Fulcio service after %d attempts: %w. This may indicate a network issue or Fulcio service unavailability", maxRetries, lastErr)
		}
		if strings.Contains(lastErr.Error(), "invalid token") || strings.Contains(lastErr.Error(), "unauthorized") {
			return nil, fmt.Errorf("fulcio rejected the OIDC token: %w. This may indicate token expiration or invalid issuer configuration", lastErr)
		}
		return nil, fmt.Errorf("failed to create signing certificate from Fulcio after %d attempts: %w", maxRetries, lastErr)
	}

	return sc, nil
}

// newClient dials Fulcio. The caller owns the connection and closes it.
func newClient(fulcioURL string, fulcioPort int, isInsecure bool) (*grpc.ClientConn, error) {
	if isInsecure {
		log.Infof("Fulcio client is running in insecure mode")
	}

	// Parse the Fulcio URL
	u, err := url.Parse(fulcioURL)
	if err != nil {
		return nil, err
	}

	// Verify that the URL is valid based on the isInsecure flag
	if (u.Scheme != "https" && !isInsecure) || u.Host == "" {
		return nil, fmt.Errorf("invalid Fulcio URL: %s", fulcioURL)
	}

	// Set up the TLS configuration
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}

	if isInsecure {
		tlsConfig.InsecureSkipVerify = true
	}

	creds := credentials.NewTLS(tlsConfig)

	// Set up the gRPC dial options
	dialOpts := []grpc.DialOption{}
	if isInsecure {
		dialOpts = append(dialOpts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	} else {
		dialOpts = append(dialOpts, grpc.WithTransportCredentials(creds))
	}

	// `passthrough` is used due to the default DNS resolver not properly recognizing no_proxy
	conn, err := grpc.NewClient("passthrough:///"+net.JoinHostPort(u.Hostname(), strconv.Itoa(fulcioPort)), dialOpts...)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// getCertHTTP requests a signing certificate from Fulcio using the HTTP/REST API
// instead of gRPC. This is useful in environments where gRPC is restricted.
func getCertHTTP(ctx context.Context, key crypto.Signer, fulcioURL string, token string) (*fulciopb.SigningCertificate, error) { //nolint:funlen
	t, err := jwt.ParseSigned(token)
	if err != nil {
		return nil, fmt.Errorf("failed to parse JWT token: %w", err)
	}

	var claims struct {
		jwt.Claims
		Email   string `json:"email"`
		Subject string `json:"sub"`
	}
	if err := t.UnsafeClaimsWithoutVerification(&claims); err != nil {
		return nil, fmt.Errorf("failed to extract claims from JWT token: %w", err)
	}

	subject := claims.Email
	if subject == "" {
		subject = claims.Subject
	}
	if subject == "" {
		return nil, errors.New("no email or subject claim found in token")
	}

	log.Debugf("Signing subject: %s", subject)

	proof, err := proveSubject(key, subject)
	if err != nil {
		return nil, err
	}

	pubBytesPEM, err := cryptoutils.MarshalPublicKeyToPEM(key.Public())
	if err != nil {
		return nil, err
	}

	payload := map[string]interface{}{
		"credentials": map[string]string{
			"oidcIdentityToken": token,
		},
		"publicKeyRequest": map[string]interface{}{
			"publicKey": map[string]string{
				"content": string(pubBytesPEM),
			},
			"proofOfPossession": proof,
		},
	}

	jsonPayload, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	// Normalize URL to avoid double-slash when fulcioURL has trailing slash
	certURL := strings.TrimRight(fulcioURL, "/") + "/api/v2/signingCert"
	req, err := http.NewRequestWithContext(ctx, "POST", certURL, bytes.NewBuffer(jsonPayload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	// Limit response body to 1MB to prevent OOM from malicious servers.
	// A typical Fulcio certificate response is only a few KB.
	const maxBodySize = 1 << 20 // 1MB
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodySize))
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		bodyStr := string(body)
		if len(bodyStr) > 500 {
			bodyStr = bodyStr[:500] + "..."
		}
		return nil, fmt.Errorf("HTTP request failed with status: %s, body: %s", resp.Status, bodyStr)
	}

	var certResp fulciopb.SigningCertificate
	if err := protojson.Unmarshal(body, &certResp); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %w", err)
	}

	return &certResp, nil
}
