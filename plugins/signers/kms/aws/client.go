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

package aws

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/aflock-ai/rookery/attestation/signer"
	"github.com/aflock-ai/rookery/attestation/signer/kms"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	akms "github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	ttlcache "github.com/jellydator/ttlcache/v3"
	"github.com/mitchellh/go-homedir"
)

type client interface {
	getHashFunc(ctx context.Context) (crypto.Hash, error)
	getSigningAlgorithm(ctx context.Context) (types.SigningAlgorithmSpec, error)
	signMLDSA(ctx context.Context, message []byte) ([]byte, error)
	sign(ctx context.Context, digest []byte, _ crypto.Hash) ([]byte, error)
	verify(ctx context.Context, sig, message io.Reader) error
	setupClient(ctx context.Context, ksp *kms.KMSSignerProvider) (err error)
	fetchKeyMetadata(ctx context.Context) (*types.KeyMetadata, error)
	fetchPublicKey(ctx context.Context) (crypto.PublicKey, error)
}

func init() {
	kms.AddProvider(ReferenceScheme, &awsClientOptions{}, func(ctx context.Context, ksp *kms.KMSSignerProvider) (cryptoutil.Signer, error) {
		return LoadSignerVerifier(ctx, ksp)
	})
}

const (
	cacheKey = "signer"
	// ReferenceScheme schemes for various KMS services are copied from https://github.com/google/go-cloud/tree/master/secrets
	ReferenceScheme = "awskms://"
)

var (
	errKMSReference = errors.New("kms specification should be in the format awskms://[ENDPOINT]/[ID/ALIAS/ARN] (endpoint optional)")

	// Key ID/ALIAS/ARN conforms to KMS standard documented here: https://docs.aws.amazon.com/kms/latest/developerguide/concepts.html#key-id
	// Key format examples:
	// Key ID: awskms:///1234abcd-12ab-34cd-56ef-1234567890ab
	// Key ID with endpoint: awskms://localhost:4566/1234abcd-12ab-34cd-56ef-1234567890ab
	// Key ARN: awskms:///arn:aws:kms:us-east-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab
	// Key ARN with endpoint: awskms://localhost:4566/arn:aws:kms:us-east-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab
	// Alias name: awskms:///alias/ExampleAlias
	// Alias name with endpoint: awskms://localhost:4566/alias/ExampleAlias
	// Alias ARN: awskms:///arn:aws:kms:us-east-2:111122223333:alias/ExampleAlias
	// Alias ARN with endpoint: awskms://localhost:4566/arn:aws:kms:us-east-2:111122223333:alias/ExampleAlias
	uuidRE       = `m?r?k?-?[A-Fa-f0-9]{8}-?[A-Fa-f0-9]{4}-?[A-Fa-f0-9]{4}-?[A-Fa-f0-9]{4}-?[A-Fa-f0-9]{12}`
	arnRE        = `arn:(?:aws|aws-us-gov|aws-cn):kms:[a-z0-9-]+:\d{12}:`
	hostRE       = `([^/]*)/`
	keyIDRE      = regexp.MustCompile(`^awskms://` + hostRE + `(` + uuidRE + `)$`)
	keyARNRE     = regexp.MustCompile(`^awskms://` + hostRE + `(` + arnRE + `key/` + uuidRE + `)$`)
	aliasNameRE  = regexp.MustCompile(`^awskms://` + hostRE + `((alias/.*))$`)
	aliasARNRE   = regexp.MustCompile(`^awskms://` + hostRE + `(` + arnRE + `(alias/.*))$`)
	allREs       = []*regexp.Regexp{keyIDRE, keyARNRE, aliasNameRE, aliasARNRE}
	providerName = fmt.Sprintf("kms-%s", strings.TrimSuffix(ReferenceScheme, "kms://"))
)

// ValidReference returns a non-nil error if the reference string is invalid
func ValidReference(ref string) error {
	for _, re := range allREs {
		if re.MatchString(ref) {
			return nil
		}
	}
	return errKMSReference
}

// ParseReference parses an awskms-scheme URI into its constituent parts.
func ParseReference(resourceID string) (endpoint, keyID, alias string, err error) {
	var v []string
	for _, re := range allREs {
		v = re.FindStringSubmatch(resourceID)
		if len(v) >= 3 {
			endpoint, keyID = v[1], v[2]
			if len(v) == 4 {
				alias = v[3]
			}
			return endpoint, keyID, alias, err
		}
	}
	err = fmt.Errorf("invalid awskms format %q", resourceID)
	return endpoint, keyID, alias, err
}

type awsClient struct {
	client   *akms.Client
	endpoint string
	keyID    string
	alias    string
	keyCache *ttlcache.Cache[string, cmk]
	options  *awsClientOptions
}

type awsClientOptions struct {
	insecureSkipVerify bool
	credentialsFile    string
	configFile         string
	profile            string
	verifyRemotely     bool
}

type Option func(*awsClientOptions)

//nolint:funlen
func (a *awsClientOptions) Init() []registry.Configurer {
	return []registry.Configurer{
		registry.BoolConfigOption(
			"remote-verify",
			"verify signature using AWS KMS remote verification. If false, the public key will be pulled from AWS KMS and verification will take place locally",
			true,
			func(sp signer.SignerProvider, verify bool) (signer.SignerProvider, error) {
				ksp, ok := sp.(*kms.KMSSignerProvider)
				if !ok {
					return sp, fmt.Errorf("provided signer provider is not a kms signer provider")
				}

				co, ok := ksp.Options[providerName].(*awsClientOptions)
				if !ok {
					return sp, fmt.Errorf("failed to get aws client options from aws kms signer provider")
				}

				WithRemoteVerify(verify)(co)
				return ksp, nil
			},
		),
		registry.BoolConfigOption(
			"insecure-skip-verify",
			"Skip verification of the server's certificate chain and host name",
			false,
			func(sp signer.SignerProvider, insecure bool) (signer.SignerProvider, error) {
				ksp, ok := sp.(*kms.KMSSignerProvider)
				if !ok {
					return sp, fmt.Errorf("provided signer provider is not a kms signer provider")
				}

				co, ok := ksp.Options[providerName].(*awsClientOptions)
				if !ok {
					return sp, fmt.Errorf("failed to get aws client options from aws kms signer provider")
				}

				WithInsecureSkipVerify(insecure)(co)
				return ksp, nil
			},
		),
		registry.StringConfigOption(
			"credentials-file",
			"The shared credentials file to use with the AWS KMS signer provider",
			"",
			func(sp signer.SignerProvider, cred string) (signer.SignerProvider, error) {
				ksp, ok := sp.(*kms.KMSSignerProvider)
				if !ok {
					return sp, fmt.Errorf("provided signer provider is not a kms signer provider")
				}

				co, ok := ksp.Options[providerName].(*awsClientOptions)
				if !ok {
					return sp, fmt.Errorf("failed to get aws client options from aws kms signer provider")
				}

				WithCredentialsFile(cred)(co)
				return ksp, nil
			},
		),
		registry.StringConfigOption(
			"config-file",
			"The shared configuration file to use with the AWS KMS signer provider",
			"",
			func(sp signer.SignerProvider, config string) (signer.SignerProvider, error) {
				ksp, ok := sp.(*kms.KMSSignerProvider)

				if !ok {
					return sp, fmt.Errorf("provided signer provider is not a kms signer provider")
				}

				co, ok := ksp.Options[providerName].(*awsClientOptions)
				if !ok {
					return sp, fmt.Errorf("failed to get aws client options from aws kms signer provider")
				}

				WithConfigFile(config)(co)
				return ksp, nil
			},
		),
		registry.StringConfigOption(
			"profile",
			"The shared configuration profile to use with the AWS KMS signer provider",
			"",
			func(sp signer.SignerProvider, profile string) (signer.SignerProvider, error) {
				ksp, ok := sp.(*kms.KMSSignerProvider)

				if !ok {
					return sp, fmt.Errorf("provided signer provider is not a kms signer provider")
				}

				co, ok := ksp.Options[providerName].(*awsClientOptions)
				if !ok {
					return sp, fmt.Errorf("failed to get aws client options from aws kms signer provider")
				}

				WithProfile(profile)(co)
				return ksp, nil
			},
		),
	}
}

func (*awsClientOptions) ProviderName() string {
	return providerName
}

func WithInsecureSkipVerify(insecure bool) Option {
	return func(opts *awsClientOptions) {
		opts.insecureSkipVerify = insecure
	}
}

func WithRemoteVerify(remote bool) Option {
	return func(opts *awsClientOptions) {
		opts.verifyRemotely = remote
	}
}

func WithCredentialsFile(cred string) Option {
	return func(opts *awsClientOptions) {
		opts.credentialsFile = cred
	}
}

func WithConfigFile(config string) Option {
	return func(opts *awsClientOptions) {
		opts.configFile = config
	}
}

func WithProfile(profile string) Option {
	return func(opts *awsClientOptions) {
		opts.profile = profile
	}
}

func newAWSClient(ctx context.Context, ksp *kms.KMSSignerProvider) (*awsClient, error) {
	if err := ValidReference(ksp.Reference); err != nil {
		return nil, err
	}
	a := &awsClient{}
	var err error
	a.endpoint, a.keyID, a.alias, err = ParseReference(ksp.Reference)
	if err != nil {
		return nil, err
	}

	if err := a.setupClient(ctx, ksp); err != nil {
		return nil, err
	}

	a.keyCache = ttlcache.New[string, cmk](
		ttlcache.WithDisableTouchOnHit[string, cmk](),
	)

	return a, nil
}

func (a *awsClient) setupClient(ctx context.Context, ksp *kms.KMSSignerProvider) (err error) {
	var ok bool
	for _, opt := range ksp.Options {
		a.options, ok = opt.(*awsClientOptions)
		if ok {
			break
		}
	}

	if a.options == nil {
		return fmt.Errorf("unable to find aws client options in aws kms signer provider")
	}

	opts := []func(*config.LoadOptions) error{}
	if a.options.insecureSkipVerify {
		log.Warn("InsecureSkipVerify is enabled for AWS KMS attestor")
		opts = append(opts, config.WithHTTPClient(&http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // nolint: gosec
			},
		}))
	}

	if a.options.credentialsFile != "" {
		f, err := homedir.Expand(a.options.credentialsFile)
		if err != nil {
			return fmt.Errorf("expanding credentials file to full path: %w", err)
		}

		log.Debug("Using file ", f, " as credentials file for AWS KMS provider")
		if _, err := os.ReadFile(f); err != nil { //nolint:gosec // G304: credentials file path is user-configured
			return fmt.Errorf("error reading credentials file: %w", err)
		}
		opts = append(opts, config.WithSharedCredentialsFiles([]string{f}))
	}

	if a.options.configFile != "" {
		f, err := homedir.Expand(a.options.configFile)
		if err != nil {
			return fmt.Errorf("expanding credentials file to full path: %w", err)
		}

		log.Debug("Using file ", f, " as config file for AWS KMS provider")
		opts = append(opts, config.WithSharedConfigFiles([]string{f}))
	}

	if a.options.profile != "" {
		log.Debug("using profile ", a.options.profile, " for AWS KMS provider")
		opts = append(opts, config.WithSharedConfigProfile(a.options.profile))
	}

	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return fmt.Errorf("loading AWS config: %w", err)
	}

	if a.endpoint != "" {
		a.client = akms.NewFromConfig(cfg, func(o *akms.Options) {
			o.BaseEndpoint = aws.String("https://" + a.endpoint)
		})
	} else {
		a.client = akms.NewFromConfig(cfg)
	}

	return err
}

func (a *awsClient) fetchCMK(ctx context.Context) (*cmk, error) {
	var err error
	cmk := &cmk{}
	cmk.PublicKey, err = a.fetchPublicKey(ctx)
	if err != nil {
		return nil, err
	}
	cmk.KeyMetadata, err = a.fetchKeyMetadata(ctx)
	if err != nil {
		return nil, err
	}
	return cmk, nil
}

func (a *awsClient) getHashFunc(ctx context.Context) (crypto.Hash, error) {
	alg, err := a.getSigningAlgorithm(ctx)
	if err != nil {
		return 0, err
	}
	return algorithmHash(alg), nil
}

func (a *awsClient) getSigningAlgorithm(ctx context.Context) (types.SigningAlgorithmSpec, error) {
	cmk, err := a.getCMK(ctx)
	if err != nil {
		return "", err
	}
	return cmk.signingAlgorithm()
}

//nolint:dupl
func (a *awsClient) getCMK(ctx context.Context) (*cmk, error) {
	var lerr error
	loader := ttlcache.LoaderFunc[string, cmk](
		func(c *ttlcache.Cache[string, cmk], key string) *ttlcache.Item[string, cmk] {
			var k *cmk
			k, lerr = a.fetchCMK(ctx)
			if lerr == nil {
				return c.Set(cacheKey, *k, time.Second*300)
			}
			return nil
		},
	)

	item := a.keyCache.Get(cacheKey, ttlcache.WithLoader[string, cmk](loader))
	if lerr == nil {
		cmk := item.Value()
		return &cmk, nil
	}
	return nil, lerr
}

func (a *awsClient) verify(ctx context.Context, sig, message io.Reader) error {
	s, err := io.ReadAll(sig)
	if err != nil {
		return err
	}

	if a.options.verifyRemotely {
		return a.verifyRemotely(ctx, s, message)
	}

	log.Debug("Verifying signature with AWS KMS locally")

	cmk, err := a.getCMK(ctx)
	if err != nil {
		return err
	}

	alg, err := cmk.signingAlgorithm()
	if err != nil {
		return err
	}
	verifier, err := cmk.verifier(alg)
	if err != nil {
		return err
	}

	return verifier.Verify(message, s)
}

func (a *awsClient) verifyRemotely(ctx context.Context, sig []byte, message io.Reader) error {
	cmk, err := a.getCMK(ctx)
	if err != nil {
		return err
	}

	alg, err := cmk.signingAlgorithm()
	if err != nil {
		return err
	}

	if isMLDSA(alg) {
		return a.verifyMLDSARemotely(ctx, cmk, sig, message)
	}

	// if we verify remotely, we need to compute the digest first
	digest, _, err := cryptoutil.ComputeDigest(message, algorithmHash(alg), awsSupportedHashFuncs)
	if err != nil {
		return err
	}
	messageType := types.MessageTypeDigest
	out, err := a.client.Verify(ctx, &akms.VerifyInput{
		KeyId:            &a.keyID,
		Message:          digest,
		MessageType:      messageType,
		Signature:        sig,
		SigningAlgorithm: alg,
	})
	return remoteVerifyResult(out, err)
}

func (a *awsClient) sign(ctx context.Context, digest []byte, _ crypto.Hash) ([]byte, error) {
	cmk, err := a.getCMK(ctx)
	if err != nil {
		return nil, err
	}
	alg, err := cmk.signingAlgorithm()
	if err != nil {
		return nil, err
	}

	messageType := types.MessageTypeDigest
	out, err := a.client.Sign(ctx, &akms.SignInput{
		KeyId:            &a.keyID,
		Message:          digest,
		MessageType:      messageType,
		SigningAlgorithm: alg,
	})
	if err != nil {
		return nil, fmt.Errorf("signing with kms: %w", err)
	}
	return out.Signature, nil
}

func (a *awsClient) fetchPublicKey(ctx context.Context) (crypto.PublicKey, error) {
	out, err := a.client.GetPublicKey(ctx, &akms.GetPublicKeyInput{
		KeyId: &a.keyID,
	})
	if err != nil {
		return nil, fmt.Errorf("getting public key: %w", err)
	}
	key, err := x509.ParsePKIXPublicKey(out.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("parsing public key: %w", err)
	}
	return key, nil
}

func (a *awsClient) fetchKeyMetadata(ctx context.Context) (*types.KeyMetadata, error) {
	out, err := a.client.DescribeKey(ctx, &akms.DescribeKeyInput{
		KeyId: &a.keyID,
	})
	if err != nil {
		return nil, fmt.Errorf("getting key metadata: %w", err)
	}
	return out.KeyMetadata, nil
}

// remoteVerifyResult admits a KMS Verify only on an affirmative answer: a
// response without an error whose SignatureValid is false (an endpoint other
// than AWS can send one) is a refusal, never a pass.
func remoteVerifyResult(out *akms.VerifyOutput, err error) error {
	if err != nil {
		return fmt.Errorf("unable to verify signature: %w", err)
	}
	if out == nil || !out.SignatureValid {
		return errors.New("unable to verify signature: kms did not report the signature valid")
	}
	return nil
}

type cmk struct {
	KeyMetadata *types.KeyMetadata
	PublicKey   crypto.PublicKey
}

// awsAlgorithmPreference is the order signingAlgorithm picks in. PKCS#1 v1.5
// ranks above RSASSA-PSS so an RSA key keeps the padding it signed with
// before the choice was explicit: KMS lists an RSA key's algorithms PKCS#1
// v1.5 first, and the old code took SigningAlgorithms[0], so signatures it
// made still verify (remotely and locally) after an upgrade.
var awsAlgorithmPreference = []types.SigningAlgorithmSpec{
	types.SigningAlgorithmSpecEcdsaSha256,
	types.SigningAlgorithmSpecEcdsaSha384,
	types.SigningAlgorithmSpecEcdsaSha512,
	types.SigningAlgorithmSpecRsassaPkcs1V15Sha256,
	types.SigningAlgorithmSpecRsassaPkcs1V15Sha384,
	types.SigningAlgorithmSpecRsassaPkcs1V15Sha512,
	types.SigningAlgorithmSpecRsassaPssSha256,
	types.SigningAlgorithmSpecRsassaPssSha384,
	types.SigningAlgorithmSpecRsassaPssSha512,
	types.SigningAlgorithmSpecMlDsaShake256,
}

// signingAlgorithm picks the one algorithm sign, verify and Verifier use for
// this key, independent of the order KMS lists them in: the first in
// awsAlgorithmPreference the key offers. The configured hash does not enter
// into it, as it never did: honouring it would move a key configured with a
// non-default hash off the algorithm its existing signatures were made with.
func (c *cmk) signingAlgorithm() (types.SigningAlgorithmSpec, error) {
	for _, alg := range awsAlgorithmPreference {
		if slices.Contains(c.KeyMetadata.SigningAlgorithms, alg) {
			return alg, nil
		}
	}
	return "", fmt.Errorf("aws kms key offers no supported signing algorithm: %v", c.KeyMetadata.SigningAlgorithms)
}

func algorithmHash(alg types.SigningAlgorithmSpec) crypto.Hash {
	switch alg {
	case types.SigningAlgorithmSpecRsassaPssSha256, types.SigningAlgorithmSpecRsassaPkcs1V15Sha256, types.SigningAlgorithmSpecEcdsaSha256:
		return crypto.SHA256
	case types.SigningAlgorithmSpecRsassaPssSha384, types.SigningAlgorithmSpecRsassaPkcs1V15Sha384, types.SigningAlgorithmSpecEcdsaSha384:
		return crypto.SHA384
	case types.SigningAlgorithmSpecRsassaPssSha512, types.SigningAlgorithmSpecRsassaPkcs1V15Sha512, types.SigningAlgorithmSpecEcdsaSha512:
		return crypto.SHA512
	default:
		// ML_DSA_SHAKE_256 signs the message itself (mldsa.go).
		return 0
	}
}

// verifier returns the local verifier for signatures made with alg, in alg's
// padding: the default RSA verifier is PSS-only (#24606).
func (c *cmk) verifier(alg types.SigningAlgorithmSpec) (cryptoutil.Verifier, error) {
	switch alg {
	case types.SigningAlgorithmSpecRsassaPkcs1V15Sha256, types.SigningAlgorithmSpecRsassaPkcs1V15Sha384, types.SigningAlgorithmSpecRsassaPkcs1V15Sha512:
		pub, ok := c.PublicKey.(*rsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("signing algorithm %s needs an RSA public key, got %T", alg, c.PublicKey)
		}
		return cryptoutil.NewRSAVerifierWithOptions(pub, algorithmHash(alg), cryptoutil.WithPKCS1v15()), nil
	}
	return cryptoutil.NewVerifier(c.PublicKey, cryptoutil.VerifyWithHash(algorithmHash(alg)))
}
