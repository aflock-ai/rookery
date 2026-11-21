// Copyright 2024 The Witness Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package hashivault

import (
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/signer/kms"
	vault "github.com/hashicorp/vault/api"
)

func init() {
	kms.AddProvider(ReferenceScheme, &clientOptions{}, func(ctx context.Context, ksp *kms.KMSSignerProvider) (cryptoutil.Signer, error) {
		return LoadSignerVerifier(ctx, ksp)
	})
}

const (
	ReferenceScheme = "hashivault://"
	providerName    = "kms-hashivault"

	// algoPKCS1v15 is Vault Transit's signature_algorithm value for RSA keys.
	// Named rather than repeated so the wire value has one definition the
	// tests assert against instead of each restating the literal.
	algoPKCS1v15 = "pkcs1v15"
)

var (
	errReference   = errors.New("kms specification should be in the format hashivault://<key>")
	referenceRegex = regexp.MustCompile(`^hashivault://(?P<path>\w(([\w-.]+)?\w)?)$`)
)

// signatureWireRegex is Transit's signature encoding,
// vault:v<key version>:<base64 signature>.
var signatureWireRegex = regexp.MustCompile(`^vault:v([0-9]+):([A-Za-z0-9+/]+={0,2})$`)

func ValidReference(ref string) error {
	if !referenceRegex.MatchString(ref) {
		return errReference
	}

	return nil
}

type client struct {
	client                   *vault.Client
	keyPath                  string
	transitSecretsEnginePath string
	keyVersion               int32

	authMethod              string
	tokenPath               string
	kubernetesAuthMountPath string
	kubernetesSaTokenPath   string
	role                    string

	// keyType is the Vault Transit key type (e.g. "rsa-2048", "ecdsa-p256",
	// "ed25519"). It is discovered lazily from the Vault server on first
	// sign/verify so we can pick the right signature_algorithm parameter.
	keyTypeOnce sync.Once
	keyType     string
	keyTypeErr  error
	// pinnedVersion is the one key version this client signs with and
	// publishes the public key of: the configured version, else the key's
	// latest_version at discovery. Pinned so a rotation while the process
	// runs cannot leave the signature and the public key on two versions.
	pinnedVersion int64
	// versions are the key versions the discovery read listed, newest
	// first. A signature without a version (the raw bytes sign returns) is
	// checked against each until Vault accepts one, so a signature made
	// before a rotation still verifies through Vault after it.
	versions []int64
}

// transitPathRegex validates the transit secrets engine path. Only allows
// alphanumeric characters, hyphens, underscores, and single forward slashes
// (for nested mounts like "transit/production"). Rejects path traversal
// sequences (".."), leading/trailing slashes, and empty segments ("//").
var transitPathRegex = regexp.MustCompile(`^[a-zA-Z0-9_-]+(/[a-zA-Z0-9_-]+)*$`)

func newClient(ctx context.Context, opts *clientOptions) (*client, error) {
	// Security: validate transitSecretsEnginePath to prevent path traversal.
	// This value is interpolated directly into Vault API paths like
	// "/<path>/sign/<key>/<hash>". Without validation, a value like
	// "../../secret/data" could access arbitrary Vault endpoints.
	if !transitPathRegex.MatchString(opts.transitSecretEnginePath) {
		return nil, fmt.Errorf("invalid transit secrets engine path %q: must match %s", opts.transitSecretEnginePath, transitPathRegex.String())
	}

	// Security: reject negative key versions. Vault expects non-negative
	// versions; negative values indicate misconfiguration.
	if opts.keyVersion < 0 {
		return nil, fmt.Errorf("invalid key version %d: must be non-negative", opts.keyVersion)
	}

	vaultConf := vault.DefaultConfig()
	if len(opts.addr) > 0 {
		vaultConf.Address = opts.addr
	}

	vaultClient, err := vault.NewClient(vaultConf)
	if err != nil {
		return nil, fmt.Errorf("could not create vault client: %w", err)
	}

	c := &client{
		client:                   vaultClient,
		keyPath:                  opts.keyPath,
		transitSecretsEnginePath: opts.transitSecretEnginePath,
		keyVersion:               opts.keyVersion,
		authMethod:               opts.authMethod,
		tokenPath:                opts.tokenPath,
		kubernetesAuthMountPath:  opts.kubernetesMountPath,
		kubernetesSaTokenPath:    opts.kubernetesSaTokenPath,
		role:                     opts.role,
	}

	authInfo, err := c.login(ctx)
	if err != nil {
		return nil, fmt.Errorf("could not authenticate with vault: %w", err)
	}

	if authInfo != nil {
		go c.periodicallyRenewAuth(ctx, authInfo)
	}

	return c, err
}

// discoverKeyType reads the key metadata from Vault Transit to determine the
// key type (rsa-*, ecdsa-*, ed25519, ...). The result is cached on the client
// so we only make one extra round-trip per process. Used to pick the correct
// signature_algorithm parameter for sign/verify.
func (c *client) discoverKeyType(ctx context.Context) (string, error) {
	c.keyTypeOnce.Do(func() { c.keyTypeErr = c.loadKey(ctx) })
	return c.keyType, c.keyTypeErr
}

// loadKey reads the key once and records its type, its versions and the
// version every sign and verify of this process uses.
func (c *client) loadKey(ctx context.Context) error {
	resp, err := c.client.Logical().ReadWithContext(
		ctx,
		fmt.Sprintf("/%v/keys/%v", c.transitSecretsEnginePath, c.keyPath),
	)
	if err != nil {
		return fmt.Errorf("could not read key type: %w", err)
	}
	if resp == nil || resp.Data == nil {
		return fmt.Errorf("empty response from vault keys read")
	}
	t, ok := resp.Data["type"]
	if !ok {
		return fmt.Errorf("no type in key response")
	}
	ts, ok := t.(string)
	if !ok {
		return fmt.Errorf("unexpected type value in key response: %T", t)
	}
	c.keyType = ts
	var latest int64
	if n, ok := resp.Data["latest_version"].(json.Number); ok {
		latest, _ = n.Int64()
	}
	c.versions = keyVersions(resp.Data["keys"])
	c.pinnedVersion = int64(c.keyVersion)
	if c.pinnedVersion == 0 {
		c.pinnedVersion = latest
	}
	if c.pinnedVersion <= 0 {
		return fmt.Errorf("key %s has no version to sign with: none configured and no latest_version in the key response", c.keyPath)
	}
	return nil
}

// keyVersions lists the positive version numbers of a key read's "keys" map,
// newest first.
func keyVersions(raw any) []int64 {
	keys, ok := raw.(map[string]interface{})
	if !ok {
		return nil
	}
	var versions []int64
	for k := range keys {
		if v, err := strconv.ParseInt(k, 10, 64); err == nil && v > 0 {
			versions = append(versions, v)
		}
	}
	sort.Slice(versions, func(i, j int) bool { return versions[i] > versions[j] })
	return versions
}

// signatureAlgorithmFor returns the Vault Transit signature_algorithm value
// appropriate for the given key type, and whether to send it at all. For
// ECDSA and Ed25519 keys, Vault picks the algorithm automatically and
// rejects requests that pass signature_algorithm=pkcs1v15.
func signatureAlgorithmFor(keyType string) (algo string, send bool) {
	switch {
	case strings.HasPrefix(keyType, "rsa-"):
		// Back-compat: Vault Transit RSA keys default to pkcs1v15 padding.
		return algoPKCS1v15, true
	default:
		// ecdsa-p256/p384/p521, ed25519, and anything else we don't know
		// about: let Vault decide.
		return "", false
	}
}

func (c *client) sign(ctx context.Context, digest []byte, hashFunc crypto.Hash) ([]byte, error) {
	hashStr, ok := supportedHashesToString[hashFunc]
	if !ok {
		return nil, fmt.Errorf("unsupported hash algorithm: %v", hashFunc.String())
	}

	keyType, err := c.discoverKeyType(ctx)
	if err != nil {
		return nil, err
	}

	payload := map[string]interface{}{
		"input":       base64.StdEncoding.Strict().EncodeToString(digest),
		"prehashed":   true,
		"key_version": c.pinnedVersion,
	}
	if algo, send := signatureAlgorithmFor(keyType); send {
		payload["signature_algorithm"] = algo
	}

	path := fmt.Sprintf("/%v/sign/%v/%v", c.transitSecretsEnginePath, c.keyPath, hashStr)
	resp, err := c.client.Logical().WriteWithContext(ctx, path, payload)

	if err != nil {
		return nil, fmt.Errorf("could not sign: %w", err)
	}

	if resp == nil || resp.Data == nil {
		return nil, fmt.Errorf("empty response from vault sign")
	}

	signature, ok := resp.Data["signature"]
	if !ok {
		return nil, fmt.Errorf("no signature in response")
	}

	sigStr, ok := signature.(string)
	if !ok {
		return nil, fmt.Errorf("invalid signature in response")
	}

	// Transit answers vault:v<version>:<base64>. The envelope must carry the
	// signature bytes themselves, the ones the key's public key verifies;
	// the wire form verifies under no key.
	m := signatureWireRegex.FindStringSubmatch(sigStr)
	if m == nil {
		return nil, fmt.Errorf("signature from vault is not in the form vault:v<version>:<base64>")
	}
	// The public key this signer publishes is the pinned version's; a
	// signature by any other version would not verify under it.
	if m[1] != strconv.FormatInt(c.pinnedVersion, 10) {
		return nil, fmt.Errorf("vault signed with key version %s, not the pinned version %d", m[1], c.pinnedVersion)
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(m[2])
	if err != nil {
		return nil, fmt.Errorf("could not decode signature from vault: %w", err)
	}

	return raw, nil
}

func (c *client) verify(ctx context.Context, r io.Reader, sig []byte, hashFunc crypto.Hash) error {
	hashStr, ok := supportedHashesToString[hashFunc]
	if !ok {
		return fmt.Errorf("unsupported hash algorithm: %v", hashFunc.String())
	}

	digest, err := cryptoutil.Digest(r, hashFunc)
	if err != nil {
		return fmt.Errorf("could not calculate digest: %w", err)
	}

	keyType, err := c.discoverKeyType(ctx)
	if err != nil {
		return err
	}

	// sign returns the raw signature; Transit verifies only its wire form,
	// which names a key version. A signature already in the wire form is
	// sent as it is. Otherwise the configured version is the only candidate;
	// with none configured the signing version is not recorded, so every
	// version the key lists is tried, newest first, until Vault accepts one.
	candidates, err := c.verifyCandidates(sig)
	if err != nil {
		return err
	}

	var lastErr error
	for _, wire := range candidates {
		err := c.verifyWire(ctx, digest, wire, keyType, hashStr)
		if err == nil {
			return nil
		}
		lastErr = err
	}
	return lastErr
}

// verifyCandidates lists the wire-form signatures to offer Vault for sig.
func (c *client) verifyCandidates(sig []byte) ([]string, error) {
	if m := signatureWireRegex.FindStringSubmatch(string(sig)); m != nil {
		// A pinned verifier accepts only its own version: Vault would accept
		// a valid signature from any version of the key, and the pin is what
		// says which versions the policy trusts.
		if c.keyVersion > 0 && m[1] != strconv.Itoa(int(c.keyVersion)) {
			return nil, fmt.Errorf("signature is from key version %s, but this verifier is pinned to version %d", m[1], c.keyVersion)
		}
		return []string{string(sig)}, nil
	}
	versions := c.versions
	if c.keyVersion > 0 {
		versions = []int64{int64(c.keyVersion)}
	} else if len(versions) == 0 {
		versions = []int64{c.pinnedVersion}
	}
	candidates := make([]string, 0, len(versions))
	for _, v := range versions {
		candidates = append(candidates, fmt.Sprintf("vault:v%d:%s", v, base64.StdEncoding.EncodeToString(sig)))
	}
	return candidates, nil
}

// verifyWire asks Vault to verify one wire-form signature over digest.
func (c *client) verifyWire(ctx context.Context, digest []byte, wire, keyType, hashStr string) error {
	payload := map[string]interface{}{
		"input":     base64.StdEncoding.Strict().EncodeToString(digest),
		"signature": wire,
		"prehashed": true,
	}
	if algo, send := signatureAlgorithmFor(keyType); send {
		payload["signature_algorithm"] = algo
	}

	resp, err := c.client.Logical().WriteWithContext(
		ctx,
		fmt.Sprintf("/%v/verify/%v/%v", c.transitSecretsEnginePath, c.keyPath, hashStr),
		payload,
	)

	if err != nil {
		return fmt.Errorf("could not verify: %w", err)
	}

	if resp == nil || resp.Data == nil {
		return fmt.Errorf("empty response from vault verify")
	}

	valid, ok := resp.Data["valid"]
	if !ok {
		return fmt.Errorf("invalid response")
	}

	validBool, ok := valid.(bool)
	if !ok {
		return fmt.Errorf("expected valid to be bool but is %T", valid)
	}

	if !validBool {
		return fmt.Errorf("failed verification")
	}

	return nil
}

func (c *client) getPublicKeyBytes(ctx context.Context) ([]byte, error) {
	// The version is pinned by discovery, the same one sign uses, so the
	// public key and the signatures always name one key version.
	if _, err := c.discoverKeyType(ctx); err != nil {
		return nil, err
	}
	resp, err := c.client.Logical().ReadWithContext(
		ctx,
		fmt.Sprintf("/%v/keys/%v", c.transitSecretsEnginePath, c.keyPath),
	)

	if err != nil {
		return nil, fmt.Errorf("could not read key: %w", err)
	}

	if resp == nil || resp.Data == nil {
		return nil, fmt.Errorf("empty response from vault keys read")
	}

	keyVersion := strconv.FormatInt(c.pinnedVersion, 10)

	keys, ok := resp.Data["keys"]
	if !ok {
		return nil, fmt.Errorf("no keys in response")
	}

	keysMap, ok := keys.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("unexpected keys value in response")
	}

	keyInfo, ok := keysMap[keyVersion]
	if !ok {
		return nil, fmt.Errorf("could not find key with version %v", keyVersion)
	}

	keyMap, ok := keyInfo.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("unexpected key data format in response")
	}

	publicKey, ok := keyMap["public_key"]
	if !ok {
		return nil, fmt.Errorf("public key not in key data")
	}

	publicKeyStr, ok := publicKey.(string)
	if !ok {
		return nil, fmt.Errorf("unexpected public key data in response")
	}

	return []byte(publicKeyStr), nil
}
