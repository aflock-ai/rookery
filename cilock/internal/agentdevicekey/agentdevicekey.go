// Package agentdevicekey holds the key of a device-bound agent principal
// (tier B, docs/design/long-lived-agent-identity.md §4.1 and §5, #12012).
//
// The key is ECDSA P-256, generated inside the TPM with fixedTPM, fixedParent
// and sensitiveDataOrigin, so its private half has never existed outside this
// TPM. What lands on disk is the TPM-wrapped blob, which only the TPM that
// created it can load: a copy of the file is useless on another machine, and
// that is the property the 365-day tier rests on.
//
// The key's one job is to sign the nonce of a credential exchange. It never
// signs evidence. The seam to the exchange client is the standard library's
// crypto.Signer: Public returns a P-256 *ecdsa.PublicKey and Sign returns an
// ASN.1 DER signature over a SHA-256 digest.
package agentdevicekey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/aflock-ai/rookery/cilock/internal/nodesign"
	"github.com/aflock-ai/rookery/cilock/internal/nodetpm"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// FileName is the blob's name inside an agent store directory. It sits next to
// the agent credential so the store directory is the one unit a node or a
// user owns.
const FileName = "agent-device-key.json"

// Custody is what the platform records for a key held this way. The platform
// labels it claimed, not attested, until an EK chain is verified there.
const Custody = "tpm"

// fileVersion is the on-disk shape; a reader refuses any other.
const fileVersion = 1

// ErrExists refuses a second key in a store that already holds one. A new key
// is a new principal and a new ceremony, never a silent replacement.
var ErrExists = errors.New("agentdevicekey: this store already holds a device key")

type file struct {
	Version int    `json:"version"`
	Custody string `json:"custody"`
	Public  string `json:"public"`  // base64 TPMT_PUBLIC
	Private string `json:"private"` // base64 TPM2B_PRIVATE
}

// Generate creates a new key in t and writes its wrapped blob to
// dir/FileName, mode 0600, refusing if the file exists. It returns the public
// key the enrollment registers.
func Generate(t transport.TPM, dir string) (*ecdsa.PublicKey, error) {
	path := filepath.Join(dir, FileName)
	if _, err := os.Lstat(path); err == nil {
		return nil, ErrExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("agentdevicekey: read store: %w", err)
	}
	srk, err := nodetpm.CreateSRK(t)
	if err != nil {
		return nil, fmt.Errorf("agentdevicekey: %w", err)
	}
	defer nodetpm.Flush(t, srk)
	blob, err := nodetpm.CreateKey(t, srk, nodetpm.SigningKeyTemplate())
	if err != nil {
		return nil, fmt.Errorf("agentdevicekey: %w", err)
	}
	pub, err := blobPublicKey(blob)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(file{
		Version: fileVersion,
		Custody: Custody,
		Public:  base64.StdEncoding.EncodeToString(blob.Public),
		Private: base64.StdEncoding.EncodeToString(blob.Private),
	})
	if err != nil {
		return nil, err
	}
	if err := WriteNew(path, b); err != nil {
		return nil, err
	}
	return pub, nil
}

// Key is a loaded device key. Close unloads it from the TPM.
type Key struct {
	*nodesign.CryptoSigner
	tpm transport.TPM
	obj *nodetpm.Object
}

var _ crypto.Signer = (*Key)(nil)

// Close flushes the key from the TPM.
func (k *Key) Close() { nodetpm.Flush(k.tpm, k.obj) }

// Open loads dir/FileName into t. It fails on any TPM other than the one that
// generated the key: the blob is wrapped under that TPM's storage root.
func Open(t transport.TPM, dir string) (*Key, error) {
	raw, err := os.ReadFile(filepath.Clean(filepath.Join(dir, FileName)))
	if err != nil {
		return nil, fmt.Errorf("agentdevicekey: %w", err)
	}
	var f file
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("agentdevicekey: decode %s: %w", FileName, err)
	}
	if f.Version != fileVersion || f.Custody != Custody {
		return nil, fmt.Errorf("agentdevicekey: %s is version %d custody %q; want version %d custody %q", FileName, f.Version, f.Custody, fileVersion, Custody)
	}
	blob := &nodetpm.Blob{}
	if blob.Public, err = base64.StdEncoding.DecodeString(f.Public); err != nil {
		return nil, fmt.Errorf("agentdevicekey: decode public blob: %w", err)
	}
	if blob.Private, err = base64.StdEncoding.DecodeString(f.Private); err != nil {
		return nil, fmt.Errorf("agentdevicekey: decode private blob: %w", err)
	}
	srk, err := nodetpm.CreateSRK(t)
	if err != nil {
		return nil, fmt.Errorf("agentdevicekey: %w", err)
	}
	defer nodetpm.Flush(t, srk)
	obj, err := nodetpm.Load(t, srk, blob)
	if err != nil {
		return nil, fmt.Errorf("agentdevicekey: the key does not load on this TPM (a copied store, or a cleared TPM): %w", err)
	}
	// NewCryptoSigner refuses a restricted key and one whose private half
	// could have existed outside a TPM, so a hand-made blob cannot pass as a
	// device key.
	s, err := nodesign.NewCryptoSigner(t, obj)
	if err != nil {
		nodetpm.Flush(t, obj)
		return nil, fmt.Errorf("agentdevicekey: %w", err)
	}
	if _, err := PublicJWK(s.Public()); err != nil {
		nodetpm.Flush(t, obj)
		return nil, err
	}
	return &Key{CryptoSigner: s, tpm: t, obj: obj}, nil
}

// PublicJWK is the JWK (RFC 7517) the enrollment registers: exactly kty, crv,
// x and y, each coordinate 32 bytes of unpadded base64url. The platform
// refuses any other member (judge-api agent_principal_device_key.go).
func PublicJWK(pub crypto.PublicKey) (string, error) {
	x, y, err := coordinates(pub)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(struct {
		Kty string `json:"kty"`
		Crv string `json:"crv"`
		X   string `json:"x"`
		Y   string `json:"y"`
	}{"EC", "P-256", x, y})
	return string(b), err
}

// Thumbprint is the RFC 7638 §3 thumbprint the platform shows the human:
// base64url SHA-256 over the required members in lexicographic order with no
// whitespace.
func Thumbprint(pub crypto.PublicKey) (string, error) {
	x, y, err := coordinates(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(`{"crv":"P-256","kty":"EC","x":"` + x + `","y":"` + y + `"}`))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func coordinates(pub crypto.PublicKey) (x, y string, err error) {
	k, ok := pub.(*ecdsa.PublicKey)
	if !ok || k.Curve != elliptic.P256() {
		return "", "", errors.New("agentdevicekey: the key is not ECDSA P-256")
	}
	var xb, yb [32]byte
	k.X.FillBytes(xb[:])
	k.Y.FillBytes(yb[:])
	return base64.RawURLEncoding.EncodeToString(xb[:]), base64.RawURLEncoding.EncodeToString(yb[:]), nil
}

func blobPublicKey(b *nodetpm.Blob) (*ecdsa.PublicKey, error) {
	pub, err := tpm2.Unmarshal[tpm2.TPMTPublic](b.Public)
	if err != nil {
		return nil, fmt.Errorf("agentdevicekey: decode public area: %w", err)
	}
	k, err := tpm2.Pub(*pub)
	if err != nil {
		return nil, fmt.Errorf("agentdevicekey: %w", err)
	}
	ec, ok := k.(*ecdsa.PublicKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("agentdevicekey: the TPM made a key that is not ECDSA P-256")
	}
	return ec, nil
}

// WriteNew writes b to path 0600 without ever replacing an existing file: a
// temporary file in the same directory, synced, then a hard link, which fails
// if path exists, then a sync of the directory so the link is durable before
// the caller registers the key anywhere. internal/enclavekey writes its store
// through this too, since both custodies share FileName.
func WriteNew(path string, b []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("agentdevicekey: %w", err)
	}
	tmp, err := os.CreateTemp(dir, "."+FileName+".*")
	if err != nil {
		return fmt.Errorf("agentdevicekey: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("agentdevicekey: %w", err)
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("agentdevicekey: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("agentdevicekey: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("agentdevicekey: %w", err)
	}
	if err := os.Link(tmp.Name(), path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return ErrExists
		}
		return fmt.Errorf("agentdevicekey: %w", err)
	}
	// The new name is durable only once the directory is. Without this a
	// power loss after enrollment registered the public key could lose the
	// file, and the machine would hold a principal it can never sign for.
	if err := os.Remove(tmp.Name()); err != nil {
		return fmt.Errorf("agentdevicekey: %w", err)
	}
	return syncDir(dir)
}

// syncDir fsyncs a directory so the entries just linked into it, and the
// temporary name just removed, survive a crash.
func syncDir(dir string) error {
	d, err := os.Open(filepath.Clean(dir))
	if err != nil {
		return fmt.Errorf("agentdevicekey: %w", err)
	}
	if err := d.Sync(); err != nil {
		_ = d.Close()
		return fmt.Errorf("agentdevicekey: sync %s: %w", dir, err)
	}
	return d.Close()
}

// StoredCustody reads which custody holds the key in dir/FileName: Custody
// for this package's TPM key, or another package's that shares FileName
// (internal/enclavekey). The opener routes the store by it.
func StoredCustody(dir string) (string, error) {
	raw, err := os.ReadFile(filepath.Clean(filepath.Join(dir, FileName)))
	if err != nil {
		return "", fmt.Errorf("agentdevicekey: %w", err)
	}
	var f struct {
		Custody string `json:"custody"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return "", fmt.Errorf("agentdevicekey: decode %s: %w", FileName, err)
	}
	return f.Custody, nil
}
